package setting

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"time"

	"github.com/imkerbos/mxid/pkg/crypto"
	"github.com/imkerbos/mxid/pkg/dberr"
	"github.com/imkerbos/mxid/pkg/event"
	"github.com/imkerbos/mxid/pkg/safego"
	"github.com/imkerbos/mxid/pkg/tenantscope"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
)

// settingsInvalidateChannel is the Redis pub/sub channel used to broadcast
// local cache invalidations to every pod. The message payload IS the cache
// key (see cacheKeyFor), so subscribers can evict directly without an extra
// re-fetch.
const settingsInvalidateChannel = "settings:invalidate"

// Service wraps Repository with typed accessors, in-process cache, and
// transparent AES encryption for sensitive fields.
//
// Cache strategy: read-through with a 60s TTL as the fallback bound, plus
// optional Redis pub/sub invalidation (SetRedisInvalidation) so a change on
// one pod evicts the entry on every pod immediately instead of waiting out
// the TTL.
type Service struct {
	repo      Repository
	masterKey *crypto.MasterKey
	eventBus  *event.Bus
	rdb       *redis.Client

	mu    sync.RWMutex
	cache map[string]cacheEntry
	// auditRetentionFloor is the deployment's minimum audit retention in days
	// (0 = none). Guarded by mu alongside the cache: it is written once at
	// startup but read by the retention cron on another goroutine.
	auditRetentionFloor int
}

// SetEventBus wires the event bus so settings changes emit a settings.updated
// audit event. Optional — a nil bus disables the emission.
func (s *Service) SetEventBus(bus *event.Bus) { s.eventBus = bus }

// SetRedisInvalidation wires cross-pod cache invalidation: local invalidations
// are broadcast on settingsInvalidateChannel, and this pod evicts its own
// cache entry when a peer broadcasts one. Optional — nil rdb keeps
// in-process-only behavior (60s TTL staleness across pods). ctx bounds the
// subscriber goroutine (pass the app worker context).
func (s *Service) SetRedisInvalidation(ctx context.Context, rdb *redis.Client, logger *zap.Logger) {
	s.rdb = rdb
	if rdb == nil {
		return
	}
	sub := rdb.Subscribe(ctx, settingsInvalidateChannel)
	// Block until the server confirms the SUBSCRIBE. rdb.Subscribe is lazy —
	// it returns before the command reaches Redis — and pub/sub has no
	// buffering for absent subscribers, so anything published in that window
	// is lost and this pod serves a stale value until the 60s TTL expires.
	// Waiting here closes the window for callers that publish right after
	// wiring (notably the cross-pod invalidation test, which is otherwise
	// flaky). Best-effort: on error the goroutine still starts, since
	// go-redis re-subscribes on reconnect and cache invalidation must never
	// block startup.
	recvCtx, cancelRecv := context.WithTimeout(ctx, 5*time.Second)
	_, _ = sub.Receive(recvCtx)
	cancelRecv()
	safego.Go(logger, "setting cache invalidation subscriber", func() {
		defer sub.Close()
		ch := sub.Channel()
		for {
			select {
			case <-ctx.Done():
				return
			case msg, ok := <-ch:
				if !ok {
					return
				}
				s.deleteLocal(msg.Payload) // payload IS the cache key
			}
		}
	})
}

func (s *Service) deleteLocal(cacheKey string) {
	s.mu.Lock()
	delete(s.cache, cacheKey)
	s.mu.Unlock()
}

type cacheEntry struct {
	value     []byte
	expiresAt time.Time
}

const cacheTTL = 60 * time.Second

// ErrNotFound — distinguishable from generic errors so callers can fall
// back to defaults gracefully.
var ErrNotFound = errors.New("setting not found")

func NewService(repo Repository, masterKey *crypto.MasterKey) *Service {
	return &Service{
		repo:      repo,
		masterKey: masterKey,
		cache:     make(map[string]cacheEntry),
	}
}

/* ──────────────── Generic Get / Set ──────────────── */

// Get reads and decodes a setting into target. Returns ErrNotFound when
// the row doesn't exist (caller should use category-specific Default*).
// Decrypts sensitive fields automatically.
func (s *Service) Get(ctx context.Context, key string, tenantID int64, target any) error {
	raw, err := s.getRaw(ctx, key, tenantID)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, target); err != nil {
		return fmt.Errorf("decode setting %s: %w", key, err)
	}
	return s.decryptSensitive(key, target)
}

// Set encrypts sensitive fields, marshals, and persists.
func (s *Service) Set(ctx context.Context, key string, tenantID int64, value any, updatedBy *int64) error {
	// Encrypt sensitive fields on a deep copy so the caller's struct stays
	// readable in plaintext.
	toStore, err := s.encryptSensitive(key, value)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(toStore)
	if err != nil {
		return fmt.Errorf("encode setting %s: %w", key, err)
	}
	if err := s.repo.Upsert(ctx, &Setting{
		Key:       key,
		TenantID:  tenantID,
		Value:     raw,
		UpdatedBy: updatedBy,
	}); err != nil {
		return err
	}
	s.invalidate(key, tenantID)

	// Emit a settings.updated audit event carrying which section changed.
	// Actor / IP are denormalized downstream from the request-scoped auditctx;
	// actor_id is also passed explicitly from the updatedBy argument.
	if s.eventBus != nil {
		payload := map[string]any{"section": key, "tenant_id": tenantID}
		if updatedBy != nil {
			payload["actor_id"] = *updatedBy
		}
		s.eventBus.Publish(ctx, event.Event{Type: event.SettingsUpdated, Payload: payload})
	}
	return nil
}

func (s *Service) getRaw(ctx context.Context, key string, tenantID int64) ([]byte, error) {
	cacheKey := cacheKeyFor(key, tenantID)

	s.mu.RLock()
	if e, ok := s.cache[cacheKey]; ok && time.Now().Before(e.expiresAt) {
		s.mu.RUnlock()
		return e.value, nil
	}
	s.mu.RUnlock()

	// System/pre-auth reads (login, bootstrap, boot) carry an explicit tenantID
	// but no ctx scope. Setting reads are always tenant-explicit, so a missing
	// scope is NOT a tenant-isolation hole — scope to the requested tenant so the
	// tenantscope plugin doesn't fail closed. Existing scope (incl. CrossTenant /
	// System escapes) is left untouched. Single root-cause fix for every pre-auth
	// setting read (login providers, bootstrap, conditional-access, ...).
	if _, ok := tenantscope.From(ctx); !ok {
		ctx = tenantscope.WithTenant(ctx, tenantID)
	}

	row, err := s.repo.Get(ctx, key, tenantID)
	if err != nil {
		if dberr.IsNotFound(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	s.mu.Lock()
	s.cache[cacheKey] = cacheEntry{value: row.Value, expiresAt: time.Now().Add(cacheTTL)}
	s.mu.Unlock()

	return row.Value, nil
}

func (s *Service) invalidate(key string, tenantID int64) {
	ck := cacheKeyFor(key, tenantID)
	s.deleteLocal(ck)
	if s.rdb != nil {
		// Best-effort; the local delete above already keeps THIS pod
		// correct even if the publish fails (redis blip).
		_ = s.rdb.Publish(context.Background(), settingsInvalidateChannel, ck).Err()
	}
}

func cacheKeyFor(key string, tenantID int64) string {
	return fmt.Sprintf("%s|%d", key, tenantID)
}

/* ──────────────── Sensitive field crypto ──────────────── */

// encryptSensitive returns a value with marked fields encrypted. Works by
// round-tripping through map[string]any so we can manipulate nested keys
// without reflection-heavy code.
func (s *Service) encryptSensitive(key string, value any) (any, error) {
	fields := sensitiveFields[key]
	if len(fields) == 0 {
		return value, nil
	}
	asJSON, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(asJSON, &m); err != nil {
		return nil, err
	}
	for _, f := range fields {
		v, ok := m[f].(string)
		if !ok || v == "" {
			continue
		}
		enc, err := s.masterKey.Encrypt([]byte(v))
		if err != nil {
			return nil, fmt.Errorf("encrypt %s.%s: %w", key, f, err)
		}
		m[f] = "enc:" + enc
	}
	return m, nil
}

// decryptSensitive walks the target (must be pointer-to-struct) and
// decrypts marked fields. Uses JSON round-trip to keep code generic.
func (s *Service) decryptSensitive(key string, target any) error {
	fields := sensitiveFields[key]
	if len(fields) == 0 {
		return nil
	}
	// Round-trip through map to find / decrypt fields, then unmarshal back.
	asJSON, err := json.Marshal(target)
	if err != nil {
		return err
	}
	var m map[string]any
	if err := json.Unmarshal(asJSON, &m); err != nil {
		return err
	}
	mutated := false
	for _, f := range fields {
		v, ok := m[f].(string)
		if !ok {
			continue
		}
		if len(v) >= 4 && v[:4] == "enc:" {
			plain, err := s.masterKey.Decrypt(v[4:])
			if err != nil {
				return fmt.Errorf("decrypt %s.%s: %w", key, f, err)
			}
			m[f] = string(plain)
			mutated = true
		}
	}
	if !mutated {
		return nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, target)
}

/* ──────────────── Defaults ──────────────── */

// DefaultMailSMTP returns reasonable empty defaults. Real SMTP config
// must be set by admin before any mail is sent (mailer.Send checks Enabled).
func DefaultMailSMTP() MailSMTP {
	return MailSMTP{
		Enabled:     false,
		Port:        587,
		TLSMode:     "starttls",
		FromName:    "MXID",
		FromAddress: "noreply@example.com",
	}
}

func DefaultMailTemplates() MailTemplates {
	return MailTemplates{
		EmailVerify: MailTemplate{
			Subject: "[MXID] 请验证您的邮箱",
			Body:    `<p>您好 {{.User.DisplayName}}，</p><p>请点击下方链接验证您的邮箱：</p><p><a href="{{.Link}}">{{.Link}}</a></p><p>链接 30 分钟内有效。</p>`,
		},
		PasswordReset: MailTemplate{
			Subject: "[MXID] 重置密码",
			Body:    `<p>请点击下方链接重置密码：</p><p><a href="{{.Link}}">{{.Link}}</a></p>`,
		},
		Welcome: MailTemplate{
			Subject: "[MXID] 欢迎加入",
			Body:    `<p>您好 {{.User.DisplayName}}，欢迎加入！</p>`,
		},
		MagicLink: MailTemplate{
			Subject: "[MXID] 一键登录链接",
			Body:    `<p>您好，请点击下方链接登录，链接 5 分钟内有效：</p><p><a href="{{.Link}}">{{.Link}}</a></p><p>若非本人操作，请忽略本邮件。</p>`,
		},
	}
}

func DefaultSecurityPolicy() SecurityPolicy {
	return SecurityPolicy{
		Password: PasswordPolicy{
			MinLength: 8, RequireUppercase: true, RequireLowercase: true,
			RequireNumber: true, RequireSpecial: false,
			HistoryCount: 5, ExpireDays: 90, ExpireWarnDays: 7,
		},
		Login: LoginPolicy{
			MaxFailedAttempts: 5, LockoutMinutes: 15, CaptchaAfterFailures: 3,
		},
		Session: SessionPolicy{
			IdleMinutes: 480, AbsoluteHours: 24, RememberMeHours: 168,
		},
		RateLimit: RateLimitPolicy{
			PerUserPerMinute: 600,
		},
	}
}

func DefaultBranding() Branding {
	return Branding{
		ProductName:  "MXID",
		PrimaryColor: "#2563eb",
	}
}

func DefaultLoginMethods() LoginMethods {
	return LoginMethods{Password: true, SMSOTP: false, EmailMagicLink: false}
}

func DefaultProtocolDefaults() ProtocolDefaults {
	return ProtocolDefaults{
		OIDCAccessTokenTTLSeconds:  900,
		OIDCRefreshTokenTTLSeconds: 604800,
		OIDCIDTokenTTLSeconds:      900,
		DefaultSubjectStrategy:     "persistent_id", // OIDC sub: opaque, rename-stable
		SAMLSubjectStrategy:        "username",      // NameID: the downstream account name
		CASSubjectStrategy:         "username",      // cas:user: the downstream account name
		SAMLAssertionTTLSeconds:    28800,
		CASTicketTTLSeconds:        60,
	}
}

func DefaultSMS() SMS                               { return SMS{Enabled: false} }
func DefaultOffboardingWebhook() OffboardingWebhook { return OffboardingWebhook{} }
func DefaultAuditPolicy() AuditPolicy {
	return AuditPolicy{RetentionDays: 365}
}
func DefaultLocalization() Localization {
	return Localization{DefaultLanguage: "zh-CN", DefaultTimezone: "Asia/Shanghai"}
}
func DefaultLicense() License { return License{} }

// DefaultMFAPolicy: off by default (opt-in so an upgrade never locks anyone
// out) with a 30-minute step-up grace window.
func DefaultMFAPolicy() MFAPolicy {
	return MFAPolicy{Mode: MFAModeOff, StepUpWindowSeconds: 1800}
}

// DefaultConditionalAccess: disabled by default (opt-in); 60-minute
// impossible-travel window.
func DefaultConditionalAccess() ConditionalAccess {
	return ConditionalAccess{ImpossibleTravelWindowMinutes: 60}
}

// DefaultExternalURLs returns empty values. Empty = fall through to
// bootstrap.Config defaults in handlers.
func DefaultExternalURLs() ExternalURLs { return ExternalURLs{} }

/* ──────────────── Typed convenience accessors ──────────────── */

func (s *Service) MailSMTP(ctx context.Context, tenantID int64) (MailSMTP, error) {
	v := DefaultMailSMTP()
	err := s.Get(ctx, KeyMailSMTP, tenantID, &v)
	if errors.Is(err, ErrNotFound) {
		return v, nil
	}
	return v, err
}

func (s *Service) SecurityPolicy(ctx context.Context, tenantID int64) (SecurityPolicy, error) {
	v := DefaultSecurityPolicy()
	err := s.Get(ctx, KeySecurityPolicy, tenantID, &v)
	if errors.Is(err, ErrNotFound) {
		return v, nil
	}
	return v, err
}

func (s *Service) Branding(ctx context.Context, tenantID int64) (Branding, error) {
	v := DefaultBranding()
	err := s.Get(ctx, KeyBranding, tenantID, &v)
	if errors.Is(err, ErrNotFound) {
		return v, nil
	}
	return v, err
}

func (s *Service) SMS(ctx context.Context, tenantID int64) (SMS, error) {
	v := DefaultSMS()
	err := s.Get(ctx, KeySMS, tenantID, &v)
	if errors.Is(err, ErrNotFound) {
		return v, nil
	}
	return v, err
}

func (s *Service) ExternalURLs(ctx context.Context, tenantID int64) (ExternalURLs, error) {
	v := DefaultExternalURLs()
	err := s.Get(ctx, KeyExternalURLs, tenantID, &v)
	if errors.Is(err, ErrNotFound) {
		return v, nil
	}
	return v, err
}

// AuditPolicy returns the EFFECTIVE audit policy: the stored one with its
// retention raised to the configured floor if it sits below it.
//
// Clamping on read rather than trusting the stored number is deliberate. The
// write path refuses a sub-floor value, so a stored one can only come from a
// deployment that predates the floor, a floor raised after the fact, or someone
// editing the row directly — and in every one of those the safe reading is that
// the floor wins. It only ever retains MORE than was asked for: no call to this
// can cause a deletion that the stored value would not already have caused.
func (s *Service) AuditPolicy(ctx context.Context, tenantID int64) (AuditPolicy, error) {
	v := DefaultAuditPolicy()
	err := s.Get(ctx, KeyAuditPolicy, tenantID, &v)
	if errors.Is(err, ErrNotFound) {
		err = nil
	}
	if floor := s.AuditRetentionFloor(); floor > 0 && v.RetentionDays > 0 && v.RetentionDays < floor {
		v.RetentionDays = floor
	}
	return v, err
}

// AuditRetentionFloor is the minimum retention this deployment will honour, in
// days. Zero means no floor.
func (s *Service) AuditRetentionFloor() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.auditRetentionFloor
}

// SetAuditRetentionFloor wires the deployment's retention floor. Called once at
// startup from the audit config; a zero disables the floor entirely.
func (s *Service) SetAuditRetentionFloor(days int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if days < 0 {
		days = 0
	}
	s.auditRetentionFloor = days
}

// ErrRetentionBelowFloor rejects an audit retention shorter than the deployment
// permits. Carries the floor because the message has to name it — telling an
// administrator only that the value is "too low" leaves them guessing.
type ErrRetentionBelowFloor struct {
	Requested int
	Floor     int
}

func (e ErrRetentionBelowFloor) Error() string {
	return fmt.Sprintf("audit retention of %d days is below this deployment's minimum of %d days",
		e.Requested, e.Floor)
}

// ValidateAuditPolicy rejects a policy that would weaken audit retention past
// what the deployment allows, or that is not a sensible period at all.
//
// RetentionDays <= 0 is NOT an error: it is how retention is switched off
// entirely, and the purge loop already reads it that way. Turning retention off
// keeps every record for ever, so it can never be the thing a floor guards
// against.
// MaxRememberMeHours caps how long a "remember me" login may last. Since the
// setting also sets the server-side session's absolute expiry (not just the
// cookie), it bounds how long a stolen session cookie stays usable.
const MaxRememberMeHours = 720

// ErrRememberMeHoursOutOfRange rejects a remember-me duration outside
// 1..MaxRememberMeHours.
type ErrRememberMeHoursOutOfRange struct{ Requested int }

func (e ErrRememberMeHoursOutOfRange) Error() string {
	return fmt.Sprintf("remember_me_hours must be between 1 and %d, got %d", MaxRememberMeHours, e.Requested)
}

// ValidateSecurityPolicy refuses a security policy whose remember-me duration
// is out of range.
func (s *Service) ValidateSecurityPolicy(p SecurityPolicy) error {
	if h := p.Session.RememberMeHours; h < 1 || h > MaxRememberMeHours {
		return ErrRememberMeHoursOutOfRange{Requested: h}
	}
	return nil
}

func (s *Service) ValidateAuditPolicy(p AuditPolicy) error {
	floor := s.AuditRetentionFloor()
	if floor > 0 && p.RetentionDays > 0 && p.RetentionDays < floor {
		return ErrRetentionBelowFloor{Requested: p.RetentionDays, Floor: floor}
	}
	return validateAlertWebhookURL(p.AlertWebhookURL)
}

// ErrBadAlertWebhookURL rejects a webhook URL that delivery would refuse.
type ErrBadAlertWebhookURL struct{ Reason string }

func (e ErrBadAlertWebhookURL) Error() string {
	return "alert webhook URL " + e.Reason
}

// validateAlertWebhookURL refuses at SAVE time what delivery would refuse
// later.
//
// Alerts go out through pkg/safehttp, which permits https only. Accepting an
// http:// URL here would store it, report "saved", and then dead-letter every
// alert against it — reproducing exactly the silent-failure the alert webhook
// was fixed to stop being. An administrator gets told now instead.
func validateAlertWebhookURL(raw string) error {
	if raw == "" {
		return nil // alerting off
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ErrBadAlertWebhookURL{Reason: "is not a valid URL"}
	}
	if u.Scheme != "https" {
		return ErrBadAlertWebhookURL{
			Reason: "must start with https:// — alerts are delivered over TLS only, " +
				"and a plain http:// endpoint would silently receive nothing",
		}
	}
	if u.Host == "" {
		return ErrBadAlertWebhookURL{Reason: "is missing a host"}
	}
	return nil
}

// OffboardingWebhook returns the configured offboarding webhook (decrypted
// secret). Disabled-by-default when unset.
func (s *Service) OffboardingWebhook(ctx context.Context, tenantID int64) (OffboardingWebhook, error) {
	v := DefaultOffboardingWebhook()
	err := s.Get(ctx, KeyOffboardingWebhook, tenantID, &v)
	if errors.Is(err, ErrNotFound) {
		return v, nil
	}
	return v, err
}

func (s *Service) MFAPolicy(ctx context.Context, tenantID int64) (MFAPolicy, error) {
	v := DefaultMFAPolicy()
	err := s.Get(ctx, KeyMFAPolicy, tenantID, &v)
	if errors.Is(err, ErrNotFound) {
		return v, nil
	}
	return v, err
}

func (s *Service) ConditionalAccess(ctx context.Context, tenantID int64) (ConditionalAccess, error) {
	v := DefaultConditionalAccess()
	err := s.Get(ctx, KeyConditionalAccess, tenantID, &v)
	if errors.Is(err, ErrNotFound) {
		return v, nil
	}
	return v, err
}

// License moved to internal/domain/platformconfig — the license token is a
// platform-level singleton, not tenant-scoped config. See platformconfig.Service.

func (s *Service) ProtocolDefaults(ctx context.Context, tenantID int64) (ProtocolDefaults, error) {
	v := DefaultProtocolDefaults()
	err := s.Get(ctx, KeyProtocolDefault, tenantID, &v)
	if errors.Is(err, ErrNotFound) {
		return v, nil
	}
	return v, err
}

func (s *Service) LoginMethods(ctx context.Context, tenantID int64) (LoginMethods, error) {
	v := DefaultLoginMethods()
	err := s.Get(ctx, KeyLoginMethods, tenantID, &v)
	if errors.Is(err, ErrNotFound) {
		return v, nil
	}
	return v, err
}

func (s *Service) Localization(ctx context.Context, tenantID int64) (Localization, error) {
	v := DefaultLocalization()
	err := s.Get(ctx, KeyLocalization, tenantID, &v)
	if errors.Is(err, ErrNotFound) {
		return v, nil
	}
	return v, err
}

func (s *Service) MailTemplates(ctx context.Context, tenantID int64) (MailTemplates, error) {
	v := DefaultMailTemplates()
	err := s.Get(ctx, KeyMailTemplates, tenantID, &v)
	if errors.Is(err, ErrNotFound) {
		return v, nil
	}
	return v, err
}
