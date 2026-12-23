package externalidp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/imkerbos/mxid/pkg/crypto"
	"github.com/imkerbos/mxid/pkg/ee/license"
	"github.com/imkerbos/mxid/pkg/event"
	"github.com/imkerbos/mxid/pkg/snowflake"
	"github.com/imkerbos/mxid/pkg/tenantscope"
	"github.com/redis/go-redis/v9"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

// encPrefix marks an encrypted config secret value. Mirrors setting.Service's
// "enc:" convention. A value lacking this prefix on load is treated as legacy
// plaintext (tolerant read) and re-encrypted on the next Update/save.
const encPrefix = "enc:"

// sensitiveConfigKeys maps an IdP Type → the config JSON sub-keys that hold a
// secret and MUST be AES-encrypted at rest + masked in responses. Keep this
// authoritative: a new secret-bearing provider field MUST be registered here
// or it leaks plaintext into the DB and admin responses.
var sensitiveConfigKeys = map[string][]string{
	TypeGitHub: {"client_secret"},
	TypeTeams:  {"client_secret"},
	TypeLark:   {"app_secret"},
	TypeFeishu: {"app_secret"},
	TypeOIDC:   {"client_secret"},
}

// MaskedIDP is the response shape for admin List/Get/Create/Update. It embeds
// the row but replaces the raw Config with a copy whose secret sub-keys are
// stripped, and surfaces a per-key "<key>_set" boolean so the admin UI can tell
// whether a secret is configured without ever receiving the plaintext or
// ciphertext.
type MaskedIDP struct {
	*ExternalIDP
	Config    map[string]any  `json:"config"`
	SecretSet map[string]bool `json:"secret_set"`
}

// MarshalJSON flattens MaskedIDP so the masked Config and SecretSet override the
// embedded row's fields in the JSON output.
func (m MaskedIDP) MarshalJSON() ([]byte, error) {
	type alias ExternalIDP
	base, err := json.Marshal((*alias)(m.ExternalIDP))
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(base, &out); err != nil {
		return nil, err
	}
	out["config"] = m.Config
	out["secret_set"] = m.SecretSet
	return json.Marshal(out)
}

// Mask returns a MaskedIDP safe to serialize to the admin browser: the secret
// config sub-keys are removed and replaced by a "<key>_set" sentinel. Never
// returns plaintext OR ciphertext for a secret.
func Mask(idp *ExternalIDP) *MaskedIDP {
	cfg := map[string]any{}
	if len(idp.Config) > 0 {
		_ = json.Unmarshal(idp.Config, &cfg)
	}
	setMap := map[string]bool{}
	for _, k := range sensitiveConfigKeys[idp.Type] {
		v, ok := cfg[k].(string)
		setMap[k] = ok && v != ""
		delete(cfg, k)
	}
	return &MaskedIDP{ExternalIDP: idp, Config: cfg, SecretSet: setMap}
}

// MaskList masks a slice of IdPs for the admin list response.
func MaskList(idps []*ExternalIDP) []*MaskedIDP {
	out := make([]*MaskedIDP, 0, len(idps))
	for _, idp := range idps {
		out = append(out, Mask(idp))
	}
	return out
}

// Service errors.
var (
	ErrIDPNotFound   = errors.New("external idp not found")
	ErrIDPDisabled   = errors.New("external idp is disabled")
	ErrIDPCodeExists = errors.New("idp code already exists")
	// ErrLicenseRequired: the IdP's type was registered as licensed and the
	// external_idp feature is not active.
	ErrLicenseRequired = errors.New("provider type requires an Enterprise Edition license")
)

// Service orchestrates CRUD for external IdPs plus the per-login state cache.
//
// State cache: each Authorize() call mints a random opaque token, persists
// (idp_id, redirect_uri, connector state) under it in Redis with a short TTL,
// and embeds the token as the `state` query parameter. Callback handler retrieves+deletes
// the entry to defeat CSRF.
type Service struct {
	repo      Repository
	registry  *Registry
	idGen     *snowflake.Generator
	rdb       *redis.Client
	eventBus  *event.Bus
	masterKey *crypto.MasterKey
	// hasFeature answers license questions; nil means license.Current().
	// A field so tests can stand in for a signed license.
	hasFeature func(license.Feature) bool
}

// NewService builds a Service. registry defaults to DefaultRegistry.
func NewService(repo Repository, idGen *snowflake.Generator, rdb *redis.Client, registry *Registry, eventBus *event.Bus, masterKey *crypto.MasterKey) *Service {
	if registry == nil {
		registry = DefaultRegistry
	}
	return &Service{repo: repo, registry: registry, idGen: idGen, rdb: rdb, eventBus: eventBus, masterKey: masterKey}
}

// requireTypeLicense is the single license rule for IdP configuration: a type
// registered as licensed needs the external_idp feature to be created or
// enabled. Logins, binds, disabling and deleting deliberately never call it —
// an IdP set up under a license that later lapsed keeps working.
func (s *Service) requireTypeLicense(idpType string) error {
	if !s.registry.RequiresLicense(idpType) {
		return nil
	}
	has := s.hasFeature
	if has == nil {
		has = license.Current().Has
	}
	if !has(license.FeatureExternalIDP) {
		return ErrLicenseRequired
	}
	return nil
}

/* ──────────────── Config secret crypto ──────────────── */

// encryptConfig returns a copy of the raw config JSON with its registered
// secret sub-keys AES-encrypted (prefixed with encPrefix). Already-encrypted
// values are left untouched so re-saving is idempotent. Mirrors
// setting.Service.encryptSensitive.
func (s *Service) encryptConfig(idpType string, raw []byte) ([]byte, error) {
	keys := sensitiveConfigKeys[idpType]
	if len(keys) == 0 || len(raw) == 0 {
		return raw, nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	mutated := false
	for _, k := range keys {
		v, ok := m[k].(string)
		if !ok || v == "" {
			continue
		}
		if strings.HasPrefix(v, encPrefix) {
			continue // already ciphertext
		}
		if s.masterKey == nil {
			// Fail closed on write: never persist a fresh plaintext secret when
			// the key is misconfigured.
			return nil, fmt.Errorf("encrypt config %s.%s: master key not configured", idpType, k)
		}
		enc, err := s.masterKey.Encrypt([]byte(v))
		if err != nil {
			return nil, fmt.Errorf("encrypt config %s.%s: %w", idpType, k, err)
		}
		m[k] = encPrefix + enc
		mutated = true
	}
	if !mutated {
		return raw, nil
	}
	return json.Marshal(m)
}

// decryptConfig returns a copy of the raw config JSON with its registered
// secret sub-keys decrypted to plaintext. Tolerant read: a value lacking the
// encPrefix is treated as legacy plaintext and passed through unchanged (it
// gets encrypted on the next Update/save). Mirrors app_cert's Encrypted-flag
// dual-read.
func (s *Service) decryptConfig(idpType string, raw []byte) ([]byte, error) {
	keys := sensitiveConfigKeys[idpType]
	if len(keys) == 0 || len(raw) == 0 {
		return raw, nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	mutated := false
	for _, k := range keys {
		v, ok := m[k].(string)
		if !ok || v == "" {
			continue
		}
		if !strings.HasPrefix(v, encPrefix) {
			continue // legacy plaintext — tolerant pass-through
		}
		if s.masterKey == nil {
			return nil, fmt.Errorf("decrypt config %s.%s: master key not configured", idpType, k)
		}
		plain, err := s.masterKey.Decrypt(strings.TrimPrefix(v, encPrefix))
		if err != nil {
			return nil, fmt.Errorf("decrypt config %s.%s: %w", idpType, k, err)
		}
		m[k] = string(plain)
		mutated = true
	}
	if !mutated {
		return raw, nil
	}
	return json.Marshal(m)
}

// buildDecrypted clones the IdP row, decrypts its config secrets in place, and
// builds the provider from the plaintext config. Used by login paths that
// genuinely need the secret. The stored row's ciphertext is never mutated.
func (s *Service) buildDecrypted(idp *ExternalIDP) (Provider, error) {
	dec, err := s.decryptConfig(idp.Type, idp.Config)
	if err != nil {
		return nil, err
	}
	clone := *idp
	clone.Config = datatypes.JSON(dec)
	return s.registry.Build(&clone)
}

// PublishLoginSuccess emits a login.success domain event for a federated
// (external-IdP) login so it lands in the audit trail — and therefore in the
// dashboard's auth-method breakdown — exactly like a local password login.
//
// Without this, external logins minted a session but never published an event,
// so the audit log only ever recorded local password logins. The dashboard
// derives its auth-method pie from LoginSuccess events, so federated users were
// invisible and the chart read "100% local". authType is the provider bucket
// (e.g. "lark"), which becomes the slice label.
func (s *Service) PublishLoginSuccess(ctx context.Context, tenantID, userID int64, authType, username, ip, userAgent string) {
	if s.eventBus == nil {
		return
	}
	s.eventBus.Publish(ctx, event.Event{
		Type: event.LoginSuccess,
		Payload: map[string]any{
			"user_id":    userID,
			"username":   username,
			"auth_type":  authType,
			"ip":         ip,
			"user_agent": userAgent,
			"tenant_id":  tenantID,
			"success":    true,
		},
	})
}

// publish emits an external-IdP config event. Actor / IP are denormalized
// downstream from the request-scoped auditctx.
func (s *Service) publish(ctx context.Context, eventType string, idp *ExternalIDP) {
	if s.eventBus == nil {
		return
	}
	s.eventBus.Publish(ctx, event.Event{
		Type:    eventType,
		Payload: map[string]any{"id": idp.ID, "name": idp.Name, "type": idp.Type},
	})
}

/* ──────────────────────── CRUD ──────────────────────── */

// CreateRequest carries fields for POST /external-idps.
type CreateRequest struct {
	Type         string         `json:"type" binding:"required"`
	Name         string         `json:"name" binding:"required,max=128"`
	Code         string         `json:"code" binding:"required,max=64"`
	Icon         *string        `json:"icon"`
	Description  *string        `json:"description"`
	Config       map[string]any `json:"config" binding:"required"`
	AutoCreate   *bool          `json:"auto_create"`
	DefaultOrgID *int64         `json:"default_org_id,string,omitempty"`
	SortOrder    int            `json:"sort_order"`
}

// UpdateRequest carries fields for PUT /external-idps/:id.
type UpdateRequest struct {
	Name         *string        `json:"name"`
	Icon         *string        `json:"icon"`
	Description  *string        `json:"description"`
	Config       map[string]any `json:"config"`
	Status       *int           `json:"status"`
	AutoCreate   *bool          `json:"auto_create"`
	DefaultOrgID *int64         `json:"default_org_id,string,omitempty"`
	SortOrder    *int           `json:"sort_order"`
}

// Create persists a new IdP row. Validates the type is registered and the
// config compiles into a Provider so admins get immediate feedback on bad
// credentials instead of discovering at first login.
func (s *Service) Create(ctx context.Context, tenantID int64, req *CreateRequest) (*ExternalIDP, error) {
	if err := s.requireTypeLicense(req.Type); err != nil {
		return nil, err
	}
	if err := ValidateIDPCode(req.Code); err != nil {
		return nil, err
	}
	if _, err := s.repo.GetByCode(ctx, tenantID, req.Code); err == nil {
		return nil, ErrIDPCodeExists
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, fmt.Errorf("check code: %w", err)
	}

	cfgRaw, err := json.Marshal(req.Config)
	if err != nil {
		return nil, fmt.Errorf("marshal config: %w", err)
	}
	autoCreate := true
	if req.AutoCreate != nil {
		autoCreate = *req.AutoCreate
	}

	idp := &ExternalIDP{
		ID:           s.idGen.Generate(),
		TenantID:     tenantID,
		Type:         req.Type,
		Name:         req.Name,
		Code:         req.Code,
		Icon:         req.Icon,
		Description:  req.Description,
		Config:       datatypes.JSON(cfgRaw),
		Status:       StatusEnabled,
		AutoCreate:   autoCreate,
		DefaultOrgID: req.DefaultOrgID,
		SortOrder:    req.SortOrder,
	}

	// Sanity-build the provider from the plaintext config so misconfigured
	// rows never land in DB.
	if _, err := s.registry.Build(idp); err != nil {
		return nil, fmt.Errorf("provider validation failed: %w", err)
	}

	// Encrypt secret config sub-keys at rest before persisting.
	enc, err := s.encryptConfig(idp.Type, idp.Config)
	if err != nil {
		return nil, err
	}
	idp.Config = datatypes.JSON(enc)

	if err := s.repo.Create(ctx, idp); err != nil {
		return nil, err
	}
	s.publish(ctx, event.IDPCreated, idp)
	return idp, nil
}

// Update applies a patch to an existing IdP.
func (s *Service) Update(ctx context.Context, id int64, req *UpdateRequest) (*ExternalIDP, error) {
	idp, err := s.repo.GetByID(ctx, id)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrIDPNotFound
		}
		return nil, err
	}
	if req.Name != nil {
		idp.Name = *req.Name
	}
	if req.Icon != nil {
		idp.Icon = req.Icon
	}
	if req.Description != nil {
		idp.Description = req.Description
	}
	// idpType is the effective provider type for crypto-key lookup (Type is
	// immutable on Update, so the stored row's Type is authoritative).
	idpType := idp.Type
	// storedConfig is the existing at-rest (encrypted) config, used to preserve
	// secret sub-keys the admin left blank/masked in the PUT body.
	storedConfig := append(datatypes.JSON(nil), idp.Config...)
	if req.Config != nil {
		merged, err := s.preserveSecrets(idpType, storedConfig, req.Config)
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal(merged)
		if err != nil {
			return nil, fmt.Errorf("marshal config: %w", err)
		}
		idp.Config = datatypes.JSON(raw)
	}
	if req.Status != nil {
		// Type is not patchable (UpdateRequest has no Type), so enabling is the
		// only update that can need a license. Re-sending "enabled" for a row
		// that already is enabled changes nothing and stays allowed.
		if *req.Status == StatusEnabled && idp.Status != StatusEnabled {
			if err := s.requireTypeLicense(idp.Type); err != nil {
				return nil, err
			}
		}
		idp.Status = *req.Status
	}
	if req.AutoCreate != nil {
		idp.AutoCreate = *req.AutoCreate
	}
	if req.DefaultOrgID != nil {
		idp.DefaultOrgID = req.DefaultOrgID
	}
	if req.SortOrder != nil {
		idp.SortOrder = *req.SortOrder
	}

	if req.Config != nil {
		// Validate against a fully-decrypted view (preserved sub-keys may still
		// be ciphertext from the stored row).
		if _, err := s.buildDecrypted(idp); err != nil {
			return nil, fmt.Errorf("provider validation failed: %w", err)
		}
		// Encrypt fresh plaintext secrets at rest; already-encrypted preserved
		// values are left untouched (encryptConfig is idempotent).
		enc, err := s.encryptConfig(idpType, idp.Config)
		if err != nil {
			return nil, err
		}
		idp.Config = datatypes.JSON(enc)
	}
	if err := s.repo.Update(ctx, idp); err != nil {
		return nil, err
	}
	s.publish(ctx, event.IDPUpdated, idp)
	return idp, nil
}

// preserveSecrets merges the incoming PUT config with the stored (encrypted)
// config: for each registered secret sub-key, if the incoming value is empty or
// the masked sentinel, the stored ciphertext is carried over; otherwise the new
// plaintext is kept. Non-secret keys come entirely from the incoming config.
func (s *Service) preserveSecrets(idpType string, stored []byte, incoming map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(incoming))
	for k, v := range incoming {
		out[k] = v
	}
	keys := sensitiveConfigKeys[idpType]
	if len(keys) == 0 {
		return out, nil
	}
	var storedMap map[string]any
	if len(stored) > 0 {
		if err := json.Unmarshal(stored, &storedMap); err != nil {
			return nil, fmt.Errorf("decode stored config: %w", err)
		}
	}
	for _, k := range keys {
		v, _ := out[k].(string)
		if v != "" && v != crypto.MaskedSecret {
			continue // admin supplied a fresh secret
		}
		// Preserve the stored value (still ciphertext) verbatim.
		if storedMap != nil {
			if sv, ok := storedMap[k]; ok {
				out[k] = sv
				continue
			}
		}
		// No stored value and none supplied → drop the empty/masked key so it
		// doesn't persist as an empty string.
		delete(out, k)
	}
	return out, nil
}

// Delete removes an IdP. Existing user_identity bindings are left in place
// so admins can audit historical links; new logins via this IdP will fail.
func (s *Service) Delete(ctx context.Context, id int64) error {
	// Load before delete so the audit event carries the IdP name/type.
	// Already gone → idempotent success (preserves the prior no-op behavior).
	idp, err := s.repo.GetByID(ctx, id)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		return err
	}
	if err := s.repo.Delete(ctx, id); err != nil {
		return err
	}
	s.publish(ctx, event.IDPDeleted, idp)
	return nil
}

// Get returns an IdP by ID.
func (s *Service) Get(ctx context.Context, id int64) (*ExternalIDP, error) {
	idp, err := s.repo.GetByID(ctx, id)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrIDPNotFound
		}
		return nil, err
	}
	return idp, nil
}

// List returns IdPs for a tenant.
func (s *Service) List(ctx context.Context, tenantID int64, enabledOnly bool) ([]*ExternalIDP, error) {
	return s.repo.List(ctx, tenantID, enabledOnly)
}

// ListPublic returns the IdPs to expose on the login pages (status=enabled).
// The Config field is stripped — secrets must never reach the browser.
//
// Rows whose type this binary has no connector for are skipped: their button
// could only ever fail (e.g. rows an EE install left behind, now served by a
// CE binary). The admin list still shows them.
func (s *Service) ListPublic(ctx context.Context, tenantID int64) ([]*ExternalIDP, error) {
	all, err := s.repo.List(ctx, tenantID, true)
	if err != nil {
		return nil, err
	}
	out := make([]*ExternalIDP, 0, len(all))
	for _, idp := range all {
		if !s.registry.Has(idp.Type) {
			continue
		}
		clone := *idp
		clone.Config = datatypes.JSON([]byte("{}"))
		out = append(out, &clone)
	}
	return out, nil
}

/* ──────────────────────── Login flow ──────────────────────── */

const (
	statePrefix = "mxid:extidp:state:"
	stateTTL    = 5 * time.Minute
)

type stateEntry struct {
	IdpID       int64  `json:"idp_id"`
	TenantID    int64  `json:"tenant_id"`
	RedirectURI string `json:"redirect_uri"`
	// FinalReturnURL is where the gateway sends the user-agent after the
	// callback fully succeeds (e.g. /portal home page). Optional.
	FinalReturnURL string `json:"final_return_url,omitempty"`
	// BindUserID is non-zero when this flow was started by a signed-in user
	// attaching an external account to their own profile, rather than by an
	// anonymous visitor signing in. The callback must never take it from the
	// query string — it is pinned here at start time and read back from Redis.
	BindUserID int64 `json:"bind_user_id,omitempty"`
	// ConnectorState is AuthorizeResponse.ConnectorState, kept server-side
	// for the matching Exchange.
	ConnectorState map[string]string `json:"connector_state,omitempty"`
	// BrowserHash ties the entry to the browser that started the login (see
	// browser_binding.go). An entry without one can never be finished.
	BrowserHash string `json:"browser_hash"`
}

// StartedLogin is what a start hands its route: the address to send the browser
// to, and the secret to leave in that browser (startCookie) for the callback.
type StartedLogin struct {
	AuthorizeURL  string
	State         string
	BrowserSecret string
}

// validConnectorState enforces the AuthorizeResponse.ConnectorState bounds.
func validConnectorState(cs map[string]string) error {
	if len(cs) > MaxConnectorStateKeys {
		return fmt.Errorf("connector state: too many keys")
	}
	for k, v := range cs {
		if k == "" || len(k) > MaxConnectorStateKey || len(v) > MaxConnectorStateValue {
			return fmt.Errorf("connector state: entry out of bounds")
		}
	}
	return nil
}

// StartLogin generates an authorize URL for the given IdP code. The caller
// (gateway) issues a 302 to the URL; the user authenticates at the IdP and
// is bounced back to redirectURI?code=...&state=...
func (s *Service) StartLogin(ctx context.Context, tenantID int64, code, redirectURI, finalReturnURL string) (*StartedLogin, error) {
	return s.start(ctx, tenantID, code, redirectURI, finalReturnURL, 0)
}

// StartBind begins an authorization round-trip whose result attaches the
// external account to bindUserID instead of signing somebody in.
func (s *Service) StartBind(ctx context.Context, tenantID int64, code, redirectURI, finalReturnURL string, bindUserID int64) (*StartedLogin, error) {
	if bindUserID == 0 {
		return nil, fmt.Errorf("bind user id required")
	}
	return s.start(ctx, tenantID, code, redirectURI, finalReturnURL, bindUserID)
}

// start builds the authorize URL and persists the OAuth state shared by
// StartLogin and StartBind. bindUserID is 0 for an anonymous login flow and
// non-zero for a signed-in user's account-linking flow; it is threaded into
// the stateEntry so the callback (FinishLogin) can recover it from Redis
// without ever trusting a caller-supplied value.
func (s *Service) start(ctx context.Context, tenantID int64, code, redirectURI, finalReturnURL string, bindUserID int64) (*StartedLogin, error) {
	// Pre-session flow: pin the explicit tenant so the IdP-config read is
	// tenant-scoped under the gorm isolation plugin.
	ctx = tenantscope.WithTenant(ctx, tenantID)
	idp, err := s.repo.GetByCode(ctx, tenantID, code)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrIDPNotFound
		}
		return nil, err
	}
	if idp.Status != StatusEnabled {
		return nil, ErrIDPDisabled
	}

	provider, err := s.buildDecrypted(idp)
	if err != nil {
		return nil, err
	}

	state, err := generateState()
	if err != nil {
		return nil, err
	}

	// Authorize first so its connector state goes into the one state entry;
	// the URL is only handed out once that entry is stored.
	auth, err := provider.Authorize(ctx, &AuthorizeRequest{State: state, RedirectURI: redirectURI})
	if err != nil {
		return nil, err
	}
	if err := validConnectorState(auth.ConnectorState); err != nil {
		return nil, err
	}

	secret, secretHash := newBrowserSecret()
	entry := stateEntry{
		IdpID:          idp.ID,
		TenantID:       tenantID,
		RedirectURI:    redirectURI,
		FinalReturnURL: finalReturnURL,
		BindUserID:     bindUserID,
		ConnectorState: auth.ConnectorState,
		BrowserHash:    secretHash,
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return nil, fmt.Errorf("encode state: %w", err)
	}
	if err := s.rdb.Set(ctx, statePrefix+state, raw, stateTTL).Err(); err != nil {
		return nil, fmt.Errorf("persist state: %w", err)
	}
	return &StartedLogin{AuthorizeURL: auth.URL, State: state, BrowserSecret: secret}, nil
}

// FinishLogin consumes the state token and runs the IdP code exchange, for the
// browser that started the login only.
//
// browserSecret is checked first. A caller that does not hold it gets the error
// of an unknown state, the code is not exchanged, and the entry is left alone:
// whoever got hold of a callback URL can then neither use it nor spend it for
// the browser it belongs to.
//
// Returns the normalised identity, the persisted IdP row so the caller can
// decide auto-create semantics, the post-callback redirect target, and the
// bind-intent user id captured at StartBind time (0 for an ordinary login
// flow). The bind user id comes ONLY from the Redis state entry — never from
// the callback's query string — so a crafted link cannot attach an external
// account to someone else's profile.
func (s *Service) FinishLogin(ctx context.Context, state, code, browserSecret string) (*ExternalIDP, *ExternalIdentity, string, int64, error) {
	if state == "" || code == "" {
		return nil, nil, "", 0, ErrStateMismatch
	}
	raw, err := s.rdb.Get(ctx, statePrefix+state).Result()
	if err != nil {
		return nil, nil, "", 0, ErrStateMismatch
	}
	var entry stateEntry
	if err := json.Unmarshal([]byte(raw), &entry); err != nil {
		return nil, nil, "", 0, fmt.Errorf("decode state: %w", err)
	}
	if !secretMatches(browserSecret, entry.BrowserHash) {
		return nil, nil, "", 0, ErrStateMismatch
	}
	// Single use: of two callbacks at once, only the one that removed the entry
	// goes on.
	won, err := s.consumePending(ctx, statePrefix, state)
	if err != nil {
		return nil, nil, "", 0, err
	}
	if !won {
		return nil, nil, "", 0, ErrStateMismatch
	}
	// The OAuth callback carries no session; the tenant was captured into the
	// state at StartLogin/StartBind. Pin it so the IdP-config read is
	// tenant-scoped.
	if entry.TenantID > 0 {
		ctx = tenantscope.WithTenant(ctx, entry.TenantID)
	}
	idp, err := s.repo.GetByID(ctx, entry.IdpID)
	if err != nil {
		return nil, nil, "", 0, err
	}
	provider, err := s.buildDecrypted(idp)
	if err != nil {
		return nil, nil, "", 0, err
	}
	identity, err := provider.Exchange(ctx, &CallbackRequest{
		Code:           code,
		State:          state,
		RedirectURI:    entry.RedirectURI,
		ConnectorState: entry.ConnectorState,
	})
	if err != nil {
		return nil, nil, "", 0, err
	}
	return idp, identity, entry.FinalReturnURL, entry.BindUserID, nil
}

const (
	pendingMFAPrefix = "mxid:extidp:mfa:"
	pendingMFATTL    = 5 * time.Minute
)

// PendingMFA is the login parked between a successful external first factor (the
// IdP redeem) and the interactive TOTP challenge that MFA policy demands before a
// session is issued. Held in Redis under a random opaque token, single-use, short
// TTL — mirrors the OAuth state cache.
type PendingMFA struct {
	UserID    int64  `json:"user_id"`
	TenantID  int64  `json:"tenant_id"`
	Provider  string `json:"provider"`
	Username  string `json:"username"`
	FinalURL  string `json:"final_url"`
	ClientIP  string `json:"client_ip"`
	UserAgent string `json:"user_agent"`
	// BrowserHash ties the entry to the browser that started the login (see
	// browser_binding.go). An entry without one can never be answered.
	BrowserHash string `json:"browser_hash"`
}

// StorePendingMFA parks a pending-MFA login and returns its lookup token.
func (s *Service) StorePendingMFA(ctx context.Context, p PendingMFA) (string, error) {
	token, err := generateState()
	if err != nil {
		return "", err
	}
	raw, _ := json.Marshal(p)
	if err := s.rdb.Set(ctx, pendingMFAPrefix+token, raw, pendingMFATTL).Err(); err != nil {
		return "", fmt.Errorf("persist pending mfa: %w", err)
	}
	return token, nil
}

// PeekPendingMFA loads a pending-MFA login WITHOUT consuming it, so a wrong TOTP
// code can be retried within the TTL (the verifier is rate-limited). Consume only
// after the code verifies.
func (s *Service) PeekPendingMFA(ctx context.Context, token string) (*PendingMFA, error) {
	if token == "" {
		return nil, ErrStateMismatch
	}
	raw, err := s.rdb.Get(ctx, pendingMFAPrefix+token).Result()
	if err != nil {
		return nil, ErrStateMismatch
	}
	var p PendingMFA
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return nil, fmt.Errorf("decode pending mfa: %w", err)
	}
	return &p, nil
}

// ConsumePendingMFA spends a pending-MFA token once its second factor verified,
// and reports whether THIS call spent it. Two proofs can verify at once (a
// passkey and a code, two codes); only the caller that gets true may finish the
// login.
func (s *Service) ConsumePendingMFA(ctx context.Context, token string) (bool, error) {
	return s.consumePending(ctx, pendingMFAPrefix, token)
}

// consumePending atomically removes a parked entry. false with no error means
// it was already spent or expired.
func (s *Service) consumePending(ctx context.Context, prefix, token string) (bool, error) {
	if token == "" {
		return false, nil
	}
	n, err := s.rdb.Del(ctx, prefix+token).Result()
	if err != nil {
		return false, fmt.Errorf("consume parked login: %w", err)
	}
	return n == 1, nil
}

const (
	pendingLinkPrefix = "mxid:extidp:link:"
	// Longer than the MFA window: this one asks the user to fetch an
	// authenticator code AND read a prompt explaining why they are being asked
	// at all, which is a page they have never seen before.
	pendingLinkTTL = 10 * time.Minute
)

// PendingLink is an external identity parked against the existing local
// account it appears to belong to, waiting for that account's holder to prove
// ownership with a TOTP code.
//
// Nothing here authorizes anything. Holding this token means "an IdP says this
// identity's email matches account N" — an attacker who can set that email at
// the IdP can reach exactly this state, which is why the verify step demands a
// factor the IdP cannot produce. Single-use, short TTL, same shape as
// PendingMFA.
type PendingLink struct {
	// CandidateUserID is the account the identity will be bound to IF the
	// TOTP check passes. Taken from the parked entry, never from the request:
	// a client-supplied user id here would be the whole vulnerability.
	CandidateUserID int64  `json:"candidate_user_id"`
	TenantID        int64  `json:"tenant_id"`
	ProviderType    string `json:"provider_type"`
	ProviderID      string `json:"provider_id"`
	ExternalID      string `json:"external_id"`
	DisplayName     string `json:"display_name"`
	// Username is the LOCAL account's username, used to mint the session and
	// to render the (masked) prompt — not the IdP's version of it.
	Username  string         `json:"username"`
	Email     string         `json:"email"`
	Raw       map[string]any `json:"raw,omitempty"`
	FinalURL  string         `json:"final_url"`
	ClientIP  string         `json:"client_ip"`
	UserAgent string         `json:"user_agent"`
	// BrowserHash: see PendingMFA.
	BrowserHash string `json:"browser_hash"`
}

// StorePendingLink parks a pending identity link and returns its lookup token.
func (s *Service) StorePendingLink(ctx context.Context, p PendingLink) (string, error) {
	token, err := generateState()
	if err != nil {
		return "", err
	}
	raw, _ := json.Marshal(p)
	if err := s.rdb.Set(ctx, pendingLinkPrefix+token, raw, pendingLinkTTL).Err(); err != nil {
		return "", fmt.Errorf("persist pending link: %w", err)
	}
	return token, nil
}

// PeekPendingLink loads a parked link WITHOUT consuming it, so a mistyped TOTP
// code can be retried inside the TTL. Consume only once the code verifies —
// same reasoning as PeekPendingMFA.
func (s *Service) PeekPendingLink(ctx context.Context, token string) (*PendingLink, error) {
	if token == "" {
		return nil, ErrStateMismatch
	}
	raw, err := s.rdb.Get(ctx, pendingLinkPrefix+token).Result()
	if err != nil {
		return nil, ErrStateMismatch
	}
	var p PendingLink
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return nil, fmt.Errorf("decode pending link: %w", err)
	}
	return &p, nil
}

// ConsumePendingLink spends a parked link before its binding is written, and
// reports whether THIS call spent it, so one parked link buys at most one
// binding (see ConsumePendingMFA).
func (s *Service) ConsumePendingLink(ctx context.Context, token string) (bool, error) {
	return s.consumePending(ctx, pendingLinkPrefix, token)
}

// generateState mints a 32-byte url-safe random token. The Redis state cache
// then verifies it on callback.
func generateState() (string, error) {
	// crypto/rand via the standard pattern; kept inline to avoid pulling
	// another helper into this package.
	const n = 32
	b := make([]byte, n)
	if _, err := randRead(b); err != nil {
		return "", err
	}
	// base64-url without padding.
	return strings.TrimRight(base64URL(b), "="), nil
}
