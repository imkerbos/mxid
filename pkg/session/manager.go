package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

// Namespace prefixes for session isolation.
const (
	NamespaceConsole  = "mxid:session:console"
	NamespacePortal   = "mxid:session:portal"
	NamespaceProtocol = "mxid:session:protocol"
)

// Session represents an authenticated user session.
type Session struct {
	ID           string    `json:"id"`
	UserID       int64     `json:"user_id"`
	TenantID     int64     `json:"tenant_id"`
	Namespace    string    `json:"namespace"`
	IP           string    `json:"ip"`
	UserAgent    string    `json:"user_agent"`
	AuthType     string    `json:"auth_type"`
	MFAVerified  bool      `json:"mfa_verified"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	LastActiveAt time.Time `json:"last_active_at"`
	// MFAVerifiedAt is the last time the user proved something on THIS session:
	// at login, or answering a step-up challenge. nil means never. StepUpProof
	// says which proof it was, and only an answered challenge opens the grace
	// window (StepUpFresh).
	MFAVerifiedAt *time.Time `json:"mfa_verified_at,omitempty"`
	// StepUpProof is what MFAVerifiedAt was earned with. Empty on sessions
	// written before the field existed: StepUpFresh reads that as a password,
	// so once, after an upgrade, a user with a factor is asked to step up again.
	StepUpProof StepUpProof `json:"step_up_proof,omitempty"`
	// MFAEnrollPending is true when the MFA policy requires this user to hold a
	// factor but they have none — the session is blocked from everything except
	// MFA enrollment until they bind one. Cleared automatically once a factor
	// is detected.
	MFAEnrollPending bool `json:"mfa_enroll_pending,omitempty"`
	// PwdChangePending is true when the user must choose a new password before
	// the session may do anything else — an administrator reset it, or the
	// account still carries the password it was seeded with. Cleared once the
	// password is changed.
	PwdChangePending bool `json:"pwd_change_pending,omitempty"`
}

// StepUpProof is the kind of proof behind a step-up stamp.
type StepUpProof string

const (
	// StepUpProofPassword: the local password, answered to a step-up prompt.
	StepUpProofPassword StepUpProof = "password"
	// StepUpProofLoginPassword: the local password, typed at login. Nobody
	// asked for it to approve anything, so it opens no step-up window
	// (StepUpFresh); forced first-factor enrolment is its one use
	// (LoginProofFresh).
	StepUpProofLoginPassword StepUpProof = "login_password"
	// StepUpProofLoginFederated: a sign-in through an external IdP, just
	// completed. Same single use as the login password: without it, an account
	// with a local password its owner does not know could not enrol the factor
	// that policy demands.
	StepUpProofLoginFederated StepUpProof = "login_federated"
	// StepUpProofLoginMagicLink and StepUpProofLoginSMS: a sign-in with an
	// emailed link or a texted code. Same single use, for the same reason.
	StepUpProofLoginMagicLink StepUpProof = "login_magic_link"
	StepUpProofLoginSMS       StepUpProof = "login_sms"
	// StepUpProofLoginFactor: a second factor, given to finish a login. Like
	// the other login proofs it opens no step-up window: the window counts only
	// an explicit prompt. Not one of LoginProofFresh's either, since the account
	// already holds a factor; its one use is a forced password change
	// (AnyLoginProofFresh).
	StepUpProofLoginFactor StepUpProof = "login_factor"
	// StepUpProofFactor: a second factor (TOTP, passkey or backup code),
	// answered to a step-up prompt.
	StepUpProofFactor StepUpProof = "factor"
)

// StepUpFresh reports whether this session passed a step-up proof within
// `window` of now, i.e. a high-risk operation may proceed without a new
// challenge. A nil MFAVerifiedAt (never verified) is never fresh. A
// non-positive window disables the grace period, forcing a challenge on every
// high-risk call.
//
// hasFactor is whether the account holds a second factor NOW. If it does, only
// a factor proof counts: a password stamp earned before the factor existed
// must not let that session strip the factor or enrol another.
//
// Kinds are allow-listed, so a login proof, or a kind this build does not know,
// is never fresh.
func (s *Session) StepUpFresh(now time.Time, window time.Duration, hasFactor bool) bool {
	if s.MFAVerifiedAt == nil || window <= 0 {
		return false
	}
	switch s.StepUpProof {
	case StepUpProofFactor:
	case StepUpProofPassword, "": // "" predates the field
		if hasFactor {
			return false
		}
	default:
		return false
	}
	return now.Before(s.MFAVerifiedAt.Add(window))
}

// LoginProofFresh reports whether this session was opened within window of now
// by a sign-in that ended at its first factor, whichever the method. It is not
// a step-up: the caller must have established that the session owes a first
// factor (authn.EnrolGate).
//
// login_factor is left out: such an account holds a factor and owes no first
// one. Should the factor be removed while the session lives, enrolling anew
// takes a step-up.
func (s *Session) LoginProofFresh(now time.Time, window time.Duration) bool {
	switch s.StepUpProof {
	case StepUpProofLoginPassword, StepUpProofLoginFederated, StepUpProofLoginMagicLink, StepUpProofLoginSMS:
	default:
		return false
	}
	return s.MFAVerifiedAt != nil && window > 0 &&
		now.Before(s.MFAVerifiedAt.Add(window))
}

// AnyLoginProofFresh is LoginProofFresh plus a login that cleared its second
// factor. Not a step-up: it serves only a password change the user is forced to
// make right after signing in, which checks the old password as well.
func (s *Session) AnyLoginProofFresh(now time.Time, window time.Duration) bool {
	if s.StepUpProof != StepUpProofLoginFactor {
		return s.LoginProofFresh(now, window)
	}
	return s.MFAVerifiedAt != nil && window > 0 &&
		now.Before(s.MFAVerifiedAt.Add(window))
}

// PolicyProvider returns runtime idle and absolute timeouts. When set,
// values are looked up per Create / Get call from admin-configured policy
// (DB-backed setting). Static fields stay as fallback when provider is nil
// or returns zero/negative values.
type PolicyProvider func(ctx context.Context) (idle, absolute time.Duration)

// EnrollDecider reports whether a NEWLY created session must be flagged
// MFAEnrollPending — i.e. the MFA policy requires this user to hold a factor
// and they have none yet. Evaluated inside Create so EVERY login path (local
// password, SMS OTP, magic link, external IdP / Lark) enforces mandatory MFA
// uniformly, instead of each handler having to remember to set the flag.
type EnrollDecider func(ctx context.Context, tenantID, userID int64) bool

// PwdChangeDecider reports whether a NEWLY created session belongs to a user
// who must pick a new password before doing anything else. Evaluated inside
// Create for the same reason as EnrollDecider: every login path (local
// password, SMS OTP, magic link, external IdP) has to enforce it, and a rule
// each handler must remember to apply is a rule that gets bypassed the next
// time a login path is added.
type PwdChangeDecider func(ctx context.Context, tenantID, userID int64) bool

// Manager handles session lifecycle operations.
type Manager struct {
	redis           *redis.Client
	idleTimeout     time.Duration
	absoluteTimeout time.Duration
	policy          PolicyProvider
	enrollDecider   EnrollDecider
	pwdDecider      PwdChangeDecider
}

// NewManager creates a session manager.
func NewManager(rdb *redis.Client, idleTimeout, absoluteTimeout time.Duration) *Manager {
	return &Manager{
		redis:           rdb,
		idleTimeout:     idleTimeout,
		absoluteTimeout: absoluteTimeout,
	}
}

// SetPolicyProvider installs a runtime policy lookup. Safe to call once
// after construction; not goroutine-safe for repeated swaps.
func (m *Manager) SetPolicyProvider(p PolicyProvider) { m.policy = p }

// SetEnrollDecider installs the mandatory-MFA-enrollment predicate applied to
// every newly created session. Nil disables mandatory enrollment. Wired once
// after construction.
func (m *Manager) SetEnrollDecider(d EnrollDecider) { m.enrollDecider = d }

// SetPwdChangeDecider installs the forced-password-change predicate applied to
// every newly created session. Nil disables the gate. Wired once after
// construction.
func (m *Manager) SetPwdChangeDecider(d PwdChangeDecider) { m.pwdDecider = d }

// CountActive returns the number of live session value keys in the given
// namespace. Session values live at `namespace:<id>`; the per-user index sets
// live at `namespace:user:<uid>` and are excluded. Uses SCAN (non-blocking) so
// it's safe to call against a production redis — it's an estimate under churn,
// which is fine for a dashboard gauge.
func (m *Manager) CountActive(ctx context.Context, namespace string) (int64, error) {
	var count int64
	prefix := namespace + ":"
	userPrefix := namespace + ":user:"
	var cursor uint64
	for {
		keys, next, err := m.redis.Scan(ctx, cursor, prefix+"*", 256).Result()
		if err != nil {
			return count, err
		}
		for _, k := range keys {
			if len(k) >= len(userPrefix) && k[:len(userPrefix)] == userPrefix {
				continue // user index set, not a session
			}
			count++
		}
		if next == 0 {
			break
		}
		cursor = next
	}
	return count, nil
}

// resolveTimeouts returns the effective (idle, absolute) for this request,
// preferring the runtime policy and falling back to the static config.
func (m *Manager) resolveTimeouts(ctx context.Context) (time.Duration, time.Duration) {
	idle, abs := m.idleTimeout, m.absoluteTimeout
	if m.policy != nil {
		if pIdle, pAbs := m.policy(ctx); pIdle > 0 && pAbs > 0 {
			idle, abs = pIdle, pAbs
		}
	}
	return idle, abs
}

// Create creates a new session.
func (m *Manager) Create(ctx context.Context, namespace string, userID, tenantID int64, ip, userAgent, authType string) (*Session, error) {
	_, absolute := m.resolveTimeouts(ctx)
	now := time.Now()
	sess := &Session{
		ID:           uuid.New().String(),
		UserID:       userID,
		TenantID:     tenantID,
		Namespace:    namespace,
		IP:           ip,
		UserAgent:    userAgent,
		AuthType:     authType,
		CreatedAt:    now,
		ExpiresAt:    now.Add(absolute),
		LastActiveAt: now,
	}

	// Mandatory-MFA enrollment gate, applied at the single session-creation
	// chokepoint so it covers every login method (password / SMS / magic link /
	// external IdP). The EnrollGate middleware then blocks a pending session from
	// everything but the MFA-enrollment surface until a factor is bound.
	if m.enrollDecider != nil && m.enrollDecider(ctx, tenantID, userID) {
		sess.MFAEnrollPending = true
	}

	// Forced password change, applied at the same chokepoint and for the same
	// reason. Until this existed, must_change_pwd was written by every admin
	// reset and read by nothing but a badge in the console — the reset promised
	// the user would have to choose a new password, and they did not.
	if m.pwdDecider != nil && m.pwdDecider(ctx, tenantID, userID) {
		sess.PwdChangePending = true
	}

	if err := m.save(ctx, sess); err != nil {
		return nil, err
	}

	// Add to user's session set for listing
	userKey := fmt.Sprintf("%s:user:%d", namespace, userID)
	m.redis.SAdd(ctx, userKey, sess.ID)
	m.extendUserIndex(ctx, userKey, absolute)

	return sess, nil
}

// ExtendAbsolute moves the session's absolute expiry to CreatedAt+d, for a
// login that opted into "remember me". It only ever lengthens: a d that would
// end the session sooner than it already ends is a no-op. The idle timeout is
// untouched and still applies, so an extended session that goes unused still
// dies at the idle limit.
//
// Called once, during the login request that minted the session, before the
// session ID has reached the client — so no concurrent Touch can race the
// read-modify-write here. No-op if the session is already gone.
func (m *Manager) ExtendAbsolute(ctx context.Context, namespace, sessionID string, d time.Duration) error {
	key := fmt.Sprintf("%s:%s", namespace, sessionID)
	data, err := m.redis.Get(ctx, key).Bytes()
	if err != nil {
		if err == redis.Nil {
			return nil
		}
		return fmt.Errorf("extend get: %w", err)
	}
	var sess Session
	if err := json.Unmarshal(data, &sess); err != nil {
		return fmt.Errorf("extend unmarshal: %w", err)
	}
	exp := sess.CreatedAt.Add(d)
	if !exp.After(sess.ExpiresAt) {
		return nil
	}
	sess.ExpiresAt = exp
	if err := m.save(ctx, &sess); err != nil {
		return err
	}
	userKey := fmt.Sprintf("%s:user:%d", sess.Namespace, sess.UserID)
	m.extendUserIndex(ctx, userKey, time.Until(exp))
	return nil
}

// extendUserIndexScript sets the index TTL to ARGV[1] ms unless the key
// already outlives it. A key with no TTL yet (PTTL -1, fresh from SADD) gets
// one.
var extendUserIndexScript = redis.NewScript(`
local cur = redis.call('PTTL', KEYS[1])
local want = tonumber(ARGV[1])
if cur < 0 or cur < want then
  return redis.call('PEXPIRE', KEYS[1], want)
end
return 0`)

// extendUserIndex lengthens, never shortens, the TTL of a user's session
// index. The index is how DeleteAllByUser finds every session to revoke on
// disable / lock / delete; if a short login reset it below the lifetime of a
// longer "remember me" session, the index would expire first and that session
// would survive the revocation. Atomic, so two logins at once cannot shrink it.
func (m *Manager) extendUserIndex(ctx context.Context, userKey string, ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	_ = extendUserIndexScript.Run(ctx, m.redis, []string{userKey}, ttl.Milliseconds()).Err()
}

// Get retrieves a session by ID. READ-ONLY: this method does NOT refresh
// LastActiveAt. Callers that represent a real user request (auth
// middleware) must call Touch() afterwards. Listing/inspection callers
// (security/sessions UI, admin tools) must NOT touch — otherwise every
// list view extends every idle session's clock and idle timeout never
// fires.
//
// Returns (nil, nil) when the session is absent, absolute-expired, or
// idle-expired. Idle/absolute expired rows are deleted as a side effect
// (cheap cleanup; idempotent).
func (m *Manager) Get(ctx context.Context, namespace, sessionID string) (*Session, error) {
	key := fmt.Sprintf("%s:%s", namespace, sessionID)
	data, err := m.redis.Get(ctx, key).Bytes()
	if err != nil {
		if err == redis.Nil {
			return nil, nil
		}
		return nil, fmt.Errorf("get session: %w", err)
	}

	var sess Session
	if err := json.Unmarshal(data, &sess); err != nil {
		return nil, fmt.Errorf("unmarshal session: %w", err)
	}

	now := time.Now()
	idle, _ := m.resolveTimeouts(ctx)
	if now.After(sess.ExpiresAt) || now.After(sess.LastActiveAt.Add(idle)) {
		_ = m.Delete(ctx, namespace, sessionID)
		return nil, nil
	}

	return &sess, nil
}

// Touch refreshes LastActiveAt on a live session. Called by the auth
// middleware after Get() succeeds on a real user request. Errors are
// logged at the caller; we don't want a Redis hiccup to fail the request.
func (m *Manager) Touch(ctx context.Context, namespace, sessionID string) error {
	key := fmt.Sprintf("%s:%s", namespace, sessionID)
	data, err := m.redis.Get(ctx, key).Bytes()
	if err != nil {
		if err == redis.Nil {
			return nil
		}
		return fmt.Errorf("touch get: %w", err)
	}
	var sess Session
	if err := json.Unmarshal(data, &sess); err != nil {
		return fmt.Errorf("touch unmarshal: %w", err)
	}
	sess.LastActiveAt = time.Now()
	return m.save(ctx, &sess)
}

// MarkMFAVerified stamps the session as having answered a step-up challenge
// with a second factor now, so subsequent high-risk operations fall inside the
// grace window. Never for a login: see MarkLoginFactor. No-op if the session is
// gone (already expired/revoked).
func (m *Manager) MarkMFAVerified(ctx context.Context, namespace, sessionID string) error {
	return m.stamp(ctx, namespace, sessionID, time.Now(), StepUpProofFactor)
}

// MarkLoginPasswordVerified stamps a session just opened with the local
// password. No step-up window: see StepUpProofLoginPassword. No-op if the
// session is gone.
func (m *Manager) MarkLoginPasswordVerified(ctx context.Context, namespace, sessionID string) error {
	return m.stamp(ctx, namespace, sessionID, time.Now(), StepUpProofLoginPassword)
}

// MarkLoginFederated stamps a session just opened through an external IdP. No
// step-up window: see StepUpProofLoginFederated. No-op if the session is gone.
func (m *Manager) MarkLoginFederated(ctx context.Context, namespace, sessionID string) error {
	return m.stamp(ctx, namespace, sessionID, time.Now(), StepUpProofLoginFederated)
}

// MarkLoginMagicLink stamps a session just opened with an emailed link. No
// step-up window: see StepUpProofLoginMagicLink. No-op if the session is gone.
func (m *Manager) MarkLoginMagicLink(ctx context.Context, namespace, sessionID string) error {
	return m.stamp(ctx, namespace, sessionID, time.Now(), StepUpProofLoginMagicLink)
}

// MarkLoginSMS stamps a session just opened with a texted code. No step-up
// window: see StepUpProofLoginSMS. No-op if the session is gone.
func (m *Manager) MarkLoginSMS(ctx context.Context, namespace, sessionID string) error {
	return m.stamp(ctx, namespace, sessionID, time.Now(), StepUpProofLoginSMS)
}

// MarkLoginFactor stamps a session just opened by a login that cleared its
// second factor. No step-up window: see StepUpProofLoginFactor. No-op if the
// session is gone.
func (m *Manager) MarkLoginFactor(ctx context.Context, namespace, sessionID string) error {
	return m.stamp(ctx, namespace, sessionID, time.Now(), StepUpProofLoginFactor)
}

// MarkPasswordVerified stamps the session as having answered a step-up with the
// local password now. It opens the grace window only while the account holds no factor (see
// StepUpFresh). No-op if the session is gone.
func (m *Manager) MarkPasswordVerified(ctx context.Context, namespace, sessionID string) error {
	return m.stamp(ctx, namespace, sessionID, time.Now(), StepUpProofPassword)
}

// CarryStepUp copies src's step-up stamp (moment and proof) onto another
// session, so a session derived through seamless SSO inherits the source's
// freshness without extending or upgrading it. A source that never passed a
// proof carries nothing.
func (m *Manager) CarryStepUp(ctx context.Context, namespace, sessionID string, src *Session) error {
	if src == nil || src.MFAVerifiedAt == nil || src.MFAVerifiedAt.IsZero() {
		return nil
	}
	return m.stamp(ctx, namespace, sessionID, *src.MFAVerifiedAt, src.StepUpProof)
}

func (m *Manager) stamp(ctx context.Context, namespace, sessionID string, at time.Time, proof StepUpProof) error {
	key := fmt.Sprintf("%s:%s", namespace, sessionID)
	data, err := m.redis.Get(ctx, key).Bytes()
	if err != nil {
		if err == redis.Nil {
			return nil
		}
		return fmt.Errorf("step-up stamp get: %w", err)
	}
	var sess Session
	if err := json.Unmarshal(data, &sess); err != nil {
		return fmt.Errorf("step-up stamp unmarshal: %w", err)
	}
	sess.MFAVerifiedAt = &at
	sess.StepUpProof = proof
	return m.save(ctx, &sess)
}

// ClearStepUpOfOthers drops the step-up stamp of every session of the user, in
// every namespace, except keepSessionID. Called when the account gains its
// first factor, so nothing proved before it carries over. The work is bounded
// by the user's own session index. Every session is attempted; the errors are
// joined.
func (m *Manager) ClearStepUpOfOthers(ctx context.Context, userID int64, keepSessionID string) error {
	var errs []error
	for _, ns := range []string{NamespaceConsole, NamespacePortal, NamespaceProtocol} {
		ids, err := m.redis.SMembers(ctx, fmt.Sprintf("%s:user:%d", ns, userID)).Result()
		if err != nil {
			errs = append(errs, fmt.Errorf("list sessions: %w", err))
			continue
		}
		for _, id := range ids {
			if id == keepSessionID {
				continue
			}
			sess, err := m.Get(ctx, ns, id)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if sess == nil || sess.MFAVerifiedAt == nil {
				continue
			}
			sess.MFAVerifiedAt = nil
			sess.StepUpProof = ""
			if err := m.save(ctx, sess); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// SetEnrollPending sets the MFA-enrollment-pending flag on a session and
// persists it. Used to force a user with no factor through enrollment before
// they can use the app, and to clear the flag once they bind one. No-op if the
// session is gone.
func (m *Manager) SetEnrollPending(ctx context.Context, namespace, sessionID string, pending bool) error {
	key := fmt.Sprintf("%s:%s", namespace, sessionID)
	data, err := m.redis.Get(ctx, key).Bytes()
	if err != nil {
		if err == redis.Nil {
			return nil
		}
		return fmt.Errorf("set enroll pending get: %w", err)
	}
	var sess Session
	if err := json.Unmarshal(data, &sess); err != nil {
		return fmt.Errorf("set enroll pending unmarshal: %w", err)
	}
	sess.MFAEnrollPending = pending
	return m.save(ctx, &sess)
}

// SetPwdChangePending flips the forced-password-change flag on a live session.
// Used to clear it once the user has chosen a new password.
func (m *Manager) SetPwdChangePending(ctx context.Context, namespace, sessionID string, pending bool) error {
	key := fmt.Sprintf("%s:%s", namespace, sessionID)
	data, err := m.redis.Get(ctx, key).Bytes()
	if err != nil {
		if err == redis.Nil {
			return nil
		}
		return fmt.Errorf("set pwd change pending get: %w", err)
	}
	var sess Session
	if err := json.Unmarshal(data, &sess); err != nil {
		return fmt.Errorf("set pwd change pending unmarshal: %w", err)
	}
	sess.PwdChangePending = pending
	return m.save(ctx, &sess)
}

// Delete removes a session.
func (m *Manager) Delete(ctx context.Context, namespace, sessionID string) error {
	key := fmt.Sprintf("%s:%s", namespace, sessionID)
	return m.redis.Del(ctx, key).Err()
}

// ListByUser returns all sessions for a user in a namespace.
func (m *Manager) ListByUser(ctx context.Context, namespace string, userID int64) ([]*Session, error) {
	userKey := fmt.Sprintf("%s:user:%d", namespace, userID)
	ids, err := m.redis.SMembers(ctx, userKey).Result()
	if err != nil {
		return nil, fmt.Errorf("list user sessions: %w", err)
	}

	sessions := make([]*Session, 0, len(ids))
	for _, id := range ids {
		sess, err := m.Get(ctx, namespace, id)
		if err != nil {
			continue
		}
		if sess != nil {
			sessions = append(sessions, sess)
		} else {
			// Cleanup stale reference
			m.redis.SRem(ctx, userKey, id)
		}
	}

	return sessions, nil
}

// DeleteAllByUser removes all sessions for a user in a namespace.
func (m *Manager) DeleteAllByUser(ctx context.Context, namespace string, userID int64) error {
	sessions, err := m.ListByUser(ctx, namespace, userID)
	if err != nil {
		return err
	}
	for _, s := range sessions {
		_ = m.Delete(ctx, namespace, s.ID)
	}
	userKey := fmt.Sprintf("%s:user:%d", namespace, userID)
	return m.redis.Del(ctx, userKey).Err()
}

func (m *Manager) save(ctx context.Context, sess *Session) error {
	data, err := json.Marshal(sess)
	if err != nil {
		return fmt.Errorf("marshal session: %w", err)
	}

	key := fmt.Sprintf("%s:%s", sess.Namespace, sess.ID)
	ttl := time.Until(sess.ExpiresAt)
	if ttl <= 0 {
		return nil
	}

	return m.redis.Set(ctx, key, data, ttl).Err()
}
