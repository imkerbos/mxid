package portal

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/internal/domain/user"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/event"
	"github.com/imkerbos/mxid/pkg/ginutil"
	"github.com/imkerbos/mxid/pkg/response"
	"github.com/imkerbos/mxid/pkg/session"
)

// ChangePasswordRequest is the request body for password change.
// TOTPCode is required when the user has TOTP enrolled (step-up auth) —
// a stolen session cookie alone cannot rotate the password.
type ChangePasswordRequest struct {
	OldPassword string `json:"old_password" binding:"required"`
	NewPassword string `json:"new_password" binding:"required"`
	TOTPCode    string `json:"totp_code"`
}

// SetPasswordRequest is the request body for setting a first-time password on
// an account that has none (external-IdP / Lark users). No old password is
// required — there is none — but the service rejects the call if the account
// already has a usable password.
type SetPasswordRequest struct {
	NewPassword string `json:"new_password" binding:"required"`
}

// VerifyTOTPRequest is the request body for TOTP verification.
type VerifyTOTPRequest struct {
	Code string `json:"code" binding:"required"`
}

// SecurityHandler serves /security endpoints. Reused by both portal and
// console route groups — namespace is what decides which session set the
// /sessions list/delete operates on, while change-password kills sessions
// in BOTH namespaces (OWASP recommendation: invalidate the user globally
// when their credential rotates).
type SecurityHandler struct {
	namespace       string
	userQuerier     UserQuerier
	sessionQuerier  SessionQuerier
	mfaQuerier      MFAQuerier
	identityQuerier IdentityQuerier
	historyQuerier  LoginHistoryQuerier
	apiTokenQuerier APITokenQuerier
	tenantID        int64
	mfaRateLimiter  *authn.MFARateLimiter
	bus             *event.Bus
	// stepUpWindowFn resolves the tenant's configured sudo window. Optional:
	// unset falls back to defaultStepUpWindow.
	stepUpWindowFn func() time.Duration
	// hasMFAFn is the engine's single "holds a second factor" definition (TOTP
	// or passkey). Optional: unset, only a verified TOTP counts, which is what
	// the engine itself answers when no passkey domain is wired.
	hasMFAFn func(ctx context.Context, userID int64) (bool, error)
	// hasLocalPasswordFn tells the enrolment gate whether a factor-less
	// account can step up with a password (authn.EnrolGate). Optional: unset
	// is read as "has a password", so the gate demands step-up.
	hasLocalPasswordFn func(ctx context.Context, tenantID, userID int64) (bool, error)
	// mfaRequiredFn reports whether the MFA policy obliges the user to hold a
	// factor. Optional: unset, the login-time password never counts.
	mfaRequiredFn func(ctx context.Context, tenantID, userID int64) (bool, error)
	// pwdChangeOwedFn reports whether the user still owes a password change.
	// Optional: unset, no change counts as forced (forcedChangeAfterLogin).
	pwdChangeOwedFn func(ctx context.Context, userID int64) (bool, error)
}

// SetPwdChangeOwed injects the forced-password-change lookup, with its error
// kept.
func (h *SecurityHandler) SetPwdChangeOwed(fn func(ctx context.Context, userID int64) (bool, error)) {
	h.pwdChangeOwedFn = fn
}

// SetMFARequired injects the MFA policy lookup, with its error kept.
func (h *SecurityHandler) SetMFARequired(fn func(ctx context.Context, tenantID, userID int64) (bool, error)) {
	h.mfaRequiredFn = fn
}

// SetHasLocalPassword injects the engine's fail-closed password lookup used
// by the first-factor enrolment gate.
func (h *SecurityHandler) SetHasLocalPassword(fn func(ctx context.Context, tenantID, userID int64) (bool, error)) {
	h.hasLocalPasswordFn = fn
}

// SetHasMFA injects the engine's HasMFA, so a passkey-only account is treated
// as holding a factor here exactly as it is at login and step-up.
func (h *SecurityHandler) SetHasMFA(fn func(ctx context.Context, userID int64) (bool, error)) {
	h.hasMFAFn = fn
}

// SetStepUpWindowProvider injects the runtime sudo window so this handler and
// authn.StepUpMiddleware agree on how recent "recent" is.
func (h *SecurityHandler) SetStepUpWindowProvider(fn func() time.Duration) { h.stepUpWindowFn = fn }

// NewSecurityHandler is exported so cmd/server can build a second copy
// for the console route group without copying the per-endpoint code.
func NewSecurityHandler(
	namespace string,
	user UserQuerier, sess SessionQuerier, mfa MFAQuerier, id IdentityQuerier,
	history LoginHistoryQuerier, apiTokens APITokenQuerier, tenantID int64,
	mfaRateLimiter *authn.MFARateLimiter, bus *event.Bus,
) *SecurityHandler {
	return &SecurityHandler{
		namespace:       namespace,
		userQuerier:     user,
		sessionQuerier:  sess,
		mfaQuerier:      mfa,
		identityQuerier: id,
		historyQuerier:  history,
		apiTokenQuerier: apiTokens,
		tenantID:        tenantID,
		mfaRateLimiter:  mfaRateLimiter,
		bus:             bus,
	}
}

// publish emits a domain event for the audit trail. Best-effort: a nil bus
// (tests) is a no-op. Actor / IP are denormalized downstream from the
// request-scoped auditctx, so the payload only carries event-specific fields.
func (h *SecurityHandler) publish(c *gin.Context, eventType string, payload map[string]any) {
	if h.bus == nil {
		return
	}
	h.bus.Publish(c.Request.Context(), event.Event{Type: eventType, Payload: payload})
}

// RegisterSecurityRoutes mounts the /security sub-tree onto `rg` — caller
// supplies the route group (portal OR console) and the handler whose
// namespace matches.
func RegisterSecurityRoutes(rg *gin.RouterGroup, h *SecurityHandler) {
	sec := rg.Group("/security")
	{
		sec.PUT("/password", h.changePassword)
		sec.POST("/password/set", h.setInitialPassword)

		sec.GET("/mfa", h.listMFA)
		sec.POST("/mfa/totp/setup", h.setupTOTP)
		sec.POST("/mfa/totp/verify", h.verifyTOTP)
		sec.DELETE("/mfa/totp", h.deleteTOTP)

		sec.GET("/identities", h.listIdentities)

		sec.GET("/sessions", h.listSessions)
		sec.DELETE("/sessions/:sid", h.deleteSession)

		sec.GET("/login-history", h.listLoginHistory)

		// Backup codes — GET returns just the remaining count, POST
		// generates a fresh set and returns plaintext (one-shot display).
		sec.GET("/mfa/backup-codes", h.countBackupCodes)
		sec.POST("/mfa/backup-codes", h.regenerateBackupCodes)

		// Personal Access Tokens.
		sec.GET("/api-tokens", h.listAPITokens)
		sec.POST("/api-tokens", h.createAPIToken)
		sec.DELETE("/api-tokens/:id", h.revokeAPIToken)
	}
}

// CreateAPITokenRequest is the create payload. Scopes are advisory unless
// the bearer middleware enforces them on a route.
type CreateAPITokenRequest struct {
	Name          string   `json:"name" binding:"required,max=128"`
	Scopes        []string `json:"scopes"`
	ExpiresInDays int      `json:"expires_in_days" binding:"omitempty,min=0,max=730"`
}

func (h *SecurityHandler) listAPITokens(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}
	if h.apiTokenQuerier == nil {
		response.OK(c, []any{})
		return
	}
	items, err := h.apiTokenQuerier.List(c.Request.Context(), userID)
	if err != nil {
		response.InternalError(c, "failed to list tokens", err)
		return
	}
	response.OK(c, items)
}

func (h *SecurityHandler) createAPIToken(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}
	if h.apiTokenQuerier == nil {
		response.InternalError(c, "api tokens not configured")
		return
	}
	var req CreateAPITokenRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}
	tid, _ := authn.GetTenantID(c)
	if tid == 0 {
		tid = h.tenantID
	}
	info, err := h.apiTokenQuerier.Create(c.Request.Context(), userID, tid, req.Name, req.Scopes, req.ExpiresInDays)
	if err != nil {
		response.InternalError(c, "failed to create token", err)
		return
	}
	h.publish(c, event.APITokenCreated, map[string]any{
		"user_id": userID, "tenant_id": tid, "name": req.Name, "scopes": req.Scopes,
	})
	response.OK(c, info)
}

func (h *SecurityHandler) revokeAPIToken(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}
	if h.apiTokenQuerier == nil {
		response.InternalError(c, "api tokens not configured")
		return
	}
	tokenID, ok := ginutil.ParseInt64Param(c, "id")
	if !ok {
		return
	}
	if err := h.apiTokenQuerier.Revoke(c.Request.Context(), userID, tokenID); err != nil {
		response.MapError(c, err)
		return
	}
	h.publish(c, event.APITokenRevoked, map[string]any{
		"id": tokenID, "user_id": userID, "tenant_id": h.tenantID, "token_id": tokenID,
	})
	response.OK(c, gin.H{"revoked": true})
}

// countBackupCodes returns the user's remaining active code count + a hint
// that they should regenerate when low. UI uses this to show the warning
// "only N codes left".
func (h *SecurityHandler) countBackupCodes(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}
	n, err := h.mfaQuerier.CountBackupCodes(c.Request.Context(), userID)
	if err != nil {
		response.InternalError(c, "failed to count backup codes", err)
		return
	}
	response.OK(c, gin.H{"remaining": n})
}

// stepUpAlreadyFresh reports whether this session passed a step-up proof
// recently enough that a further challenge would be noise. hasFactor is whether
// the account holds a second factor now (a password proof then does not count).
// Falls closed: no session id, no querier or an unreadable session all mean
// "not fresh", so the TOTP path below still runs.
func (h *SecurityHandler) stepUpAlreadyFresh(c *gin.Context, hasFactor bool) bool {
	return h.freshWithin(c, h.stepUpWindow(), hasFactor)
}

func (h *SecurityHandler) freshWithin(c *gin.Context, window time.Duration, hasFactor bool) bool {
	if h.sessionQuerier == nil {
		return false
	}
	sid := c.GetString(authn.CtxSessionID)
	if sid == "" {
		return false
	}
	return h.sessionQuerier.StepUpFreshWithin(c.Request.Context(), h.namespace, sid, window, hasFactor)
}

// StepUpFresh is the same check for the gates that take only the request (TOTP
// removal and the passkey routes on this surface), so every self-service gate
// reads the sudo window the same way, including what a zero window means. The
// factors are looked up here; a failed lookup reads as "not fresh".
func (h *SecurityHandler) StepUpFresh(c *gin.Context) bool {
	userID, ok := authn.GetUserID(c)
	if !ok {
		return false
	}
	anyFactor, _, err := h.secondFactors(c.Request.Context(), userID)
	if err != nil {
		return false
	}
	return h.stepUpAlreadyFresh(c, anyFactor)
}

// LoginProofForEnrolment is authn.EnrolGate.LoginProof for this surface, shared
// with its passkey routes. The gate has already established that the account
// holds no factor. A failed policy lookup reads as "not obliged": the user is
// then prompted, never waved through.
func (h *SecurityHandler) LoginProofForEnrolment(c *gin.Context) bool {
	userID, ok := authn.GetUserID(c)
	sid := c.GetString(authn.CtxSessionID)
	if !ok || sid == "" || h.sessionQuerier == nil || h.mfaRequiredFn == nil {
		return false
	}
	ctx := c.Request.Context()
	if !h.sessionQuerier.LoginProofFreshWithin(ctx, h.namespace, sid, h.stepUpWindow()) {
		return false
	}
	tid, _ := authn.GetTenantID(c)
	required, err := h.mfaRequiredFn(ctx, tid, userID)
	return err == nil && required
}

// secondFactors reports whether the user holds any second factor, and whether
// one of them is a verified TOTP (the factor whose code the request bodies on
// this handler may carry). Fails closed: a lookup error is returned, never
// read as "no factor".
func (h *SecurityHandler) secondFactors(ctx context.Context, userID int64) (anyFactor, totp bool, err error) {
	if h.mfaQuerier == nil {
		return false, false, errors.New("mfa querier not configured")
	}
	mfas, err := h.mfaQuerier.ListMFA(ctx, userID)
	if err != nil {
		return false, false, err
	}
	totp = hasVerifiedTOTP(mfas)
	if h.hasMFAFn == nil {
		return totp, totp, nil
	}
	anyFactor, err = h.hasMFAFn(ctx, userID)
	if err != nil {
		return false, false, err
	}
	return anyFactor || totp, totp, nil
}

// requireSecondFactorProof gates a write that a stolen session must not be
// able to make on an account that holds a second factor. It returns true when
// the request may proceed, having written the refusal otherwise.
//
//   - no factor at all: proceed (nothing to prove; first enrolment).
//   - the session passed MFA inside the sudo window: proceed.
//   - a verified TOTP: the TOTP code in the body is the proof, as before
//     passkeys (rate-limited; a missing code is NumTOTPRequired, so the
//     existing forms keep revealing their code field).
//   - otherwise (a passkey-only account): 403 step_up_required, which the SPA
//     interceptor answers with the step-up prompt and a single retry.
func (h *SecurityHandler) requireSecondFactorProof(c *gin.Context, userID int64, totpCode string) bool {
	ctx := c.Request.Context()
	anyFactor, totp, err := h.secondFactors(ctx, userID)
	if err != nil {
		response.InternalError(c, "mfa status check failed", err)
		return false
	}
	if !anyFactor || h.stepUpAlreadyFresh(c, anyFactor) {
		return true
	}
	if !totp {
		response.Forbidden(c, errcode.NumStepUpRequiredNum, "step-up mfa required for this operation")
		return false
	}
	return h.requireTOTPCode(c, userID, totpCode)
}

// forcedChangeAfterLogin reports whether this request is the password change the
// user was made to make on signing in: the session is held at the
// forced-change gate, the change is still owed, and the sign-in is recent. The
// debt is looked up again because the session's flag can outlive it; a failed
// lookup reads as "not forced", so the factor is asked for.
func (h *SecurityHandler) forcedChangeAfterLogin(c *gin.Context, userID int64) bool {
	sid := c.GetString(authn.CtxSessionID)
	if !c.GetBool(authn.CtxPwdChangePending) || sid == "" || h.sessionQuerier == nil || h.pwdChangeOwedFn == nil {
		return false
	}
	ctx := c.Request.Context()
	if !h.sessionQuerier.AnyLoginProofFreshWithin(ctx, h.namespace, sid, h.stepUpWindow()) {
		return false
	}
	owed, err := h.pwdChangeOwedFn(ctx, userID)
	return err == nil && owed
}

// allowAttempt refuses a caller who is out of attempts on the budget login MFA
// and step-up share, having written the 429.
func (h *SecurityHandler) allowAttempt(c *gin.Context, userID int64) bool {
	err := h.mfaRateLimiter.Check(c.Request.Context(), userID, c.ClientIP())
	if err == nil {
		return true
	}
	var rle *authn.MFARateLimitError
	if errors.As(err, &rle) {
		c.Header("Retry-After", strconv.Itoa(int(rle.RetryAfter.Seconds())))
	}
	response.Error(c, http.StatusTooManyRequests, errcode.NumTooManyAttempts, "mfa rate limited", err.Error())
	return false
}

// requireTOTPCode checks the TOTP code carried in a request body, having
// written the refusal otherwise.
func (h *SecurityHandler) requireTOTPCode(c *gin.Context, userID int64, totpCode string) bool {
	ctx := c.Request.Context()
	ip := c.ClientIP()
	if !h.allowAttempt(c, userID) {
		return false
	}
	if totpCode == "" {
		// 40007 (NOT 40005): 40005 is the user domain's password-reused
		// code, which the frontend localizes as such — reusing it here
		// made a missing-TOTP error render "password already used".
		response.BadRequest(c, errcode.NumTOTPRequired, "totp code required")
		return false
	}
	if err := h.mfaQuerier.VerifyTOTP(ctx, userID, totpCode); err != nil {
		if errors.Is(err, user.ErrMFACodeReused) {
			// The right digits, already spent: typically by the enrolment a moment
			// ago. Not a guess, so it does not count towards the lockout.
			response.BadRequest(c, errcode.NumTOTPCodeReused, "totp code already used, wait for the next one")
			return false
		}
		h.mfaRateLimiter.RecordFailure(ctx, userID, ip)
		response.BadRequest(c, errcode.NumInvalidCode, "invalid totp code")
		return false
	}
	h.mfaRateLimiter.Reset(ctx, userID, ip)
	return true
}

// stepUpWindow is the sudo window. Read from the injected provider when one is
// wired; the fallback matches the product default so a deployment that has not
// overridden it behaves identically either way.
func (h *SecurityHandler) stepUpWindow() time.Duration {
	if h.stepUpWindowFn != nil {
		if w := h.stepUpWindowFn(); w > 0 {
			return w
		}
	}
	return defaultStepUpWindow
}

const defaultStepUpWindow = 10 * time.Minute

// backupCodeProofWindow is how recent a passkey-only account's factor proof
// must be to mint backup codes: long enough for the SPA's prompt-then-retry,
// far too short for a sudo window left open on an unattended session.
const backupCodeProofWindow = 60 * time.Second

// hasVerifiedTOTP checks the MFA list for an active TOTP factor.
func hasVerifiedTOTP(items []*MFAInfo) bool {
	for _, m := range items {
		if m.Type == "totp" && m.Verified {
			return true
		}
	}
	return false
}

// regenerateBackupCodes wipes any existing codes and mints 10 fresh ones.
// The plaintext is returned ONCE — callers must surface them immediately
// to the user; server-side only bcrypt hashes persist.
//
// RegenerateBackupCodesRequest carries the step-up TOTP code. Regenerate
// is high-impact (invalidates all old codes) so we require a fresh proof
// of possession even though the caller already has a valid session.
type RegenerateBackupCodesRequest struct {
	TOTPCode string `json:"totp_code"`
}

func (h *SecurityHandler) regenerateBackupCodes(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}
	var req RegenerateBackupCodesRequest
	_ = c.ShouldBindJSON(&req)

	// Backup codes only stand in for a factor the account holds. Minted on an
	// account with none, they would survive a later enrolment and then answer
	// login MFA and step-up: a stolen session could pre-plant its own recovery
	// codes. Fails closed on a lookup error.
	anyFactor, totp, err := h.secondFactors(c.Request.Context(), userID)
	if err != nil {
		response.InternalError(c, "mfa status check failed", err)
		return
	}
	if !anyFactor {
		response.Forbidden(c, errcode.NumBackupCodesNeedFactor, "backup codes need a second factor")
		return
	}

	// Backup codes answer login MFA and step-up and outlive the session, so
	// minting them needs a proof made for this request; the sudo window is not
	// one:
	//   - an account with TOTP sends a valid code every time.
	//   - a passkey-only account has no code to send, so its session must have
	//     proved a factor (passkey or backup code, never the password) within
	//     backupCodeProofWindow. Otherwise it gets step_up_required, and the
	//     SPA prompts and retries within that window.
	if totp {
		if !h.requireTOTPCode(c, userID, req.TOTPCode) {
			return
		}
	} else if !h.freshWithin(c, backupCodeProofWindow, true) {
		response.Forbidden(c, errcode.NumStepUpRequiredNum, "step-up mfa required for this operation")
		return
	}

	codes, err := h.mfaQuerier.GenerateBackupCodes(c.Request.Context(), userID)
	if err != nil {
		response.InternalError(c, "failed to generate backup codes", err)
		return
	}
	response.OK(c, gin.H{"codes": codes})
}

// listLoginHistory returns the recent login/logout/MFA-fail events for
// the requesting user. Default limit 50, max 200 (protect audit_log).
func (h *SecurityHandler) listLoginHistory(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}
	if h.historyQuerier == nil {
		response.OK(c, []any{})
		return
	}
	limit := 50
	if v := c.Query("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	if limit < 1 {
		limit = 1
	}
	if limit > 200 {
		limit = 200
	}
	tid, _ := authn.GetTenantID(c)
	if tid == 0 {
		tid = h.tenantID
	}
	items, err := h.historyQuerier.ListLoginHistory(c.Request.Context(), tid, userID, limit)
	if err != nil {
		response.InternalError(c, "failed to load login history", err)
		return
	}
	response.OK(c, items)
}

// changePassword handles password change.
func (h *SecurityHandler) changePassword(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}

	var req ChangePasswordRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}

	// Step-up: if TOTP is enrolled, require a fresh code. Old-password
	// alone is not enough because session-hijack attackers may already
	// have it (keylogger). TOTP code shares the rate limiter to prevent
	// brute force.
	//
	// A session that answered a step-up within the window already satisfies that.
	//
	// So does the sign-in itself, for a forced change only. Sign-in and this
	// request fall inside the same 30-second TOTP window, so the only code the
	// user has is the one they just spent, and it comes back rejected as a
	// replay. An account forced to change its password at first sign-in — the
	// seeded administrator, or anyone an admin just reset — could not change it
	// at all, and every other route is closed until they do. The old password is
	// still checked below.
	//
	// The demand is keyed on any second factor (TOTP or passkey). A TOTP
	// account keeps answering with the code in the body; a passkey-only account
	// is answered with step_up_required, which the SPA turns into the step-up
	// prompt before retrying this same request.
	if !h.forcedChangeAfterLogin(c, userID) && !h.requireSecondFactorProof(c, userID, req.TOTPCode) {
		return
	}

	// The old password is a guess like the one typed at a step-up, so it draws on
	// the same budget: a session must not get a second set of tries here. A new
	// password the policy refuses is no guess, and proves nothing to reset on.
	if !h.allowAttempt(c, userID) {
		return
	}
	if err := h.userQuerier.ChangePassword(c.Request.Context(), userID, req.OldPassword, req.NewPassword); err != nil {
		if errors.Is(err, user.ErrInvalidPassword) {
			h.mfaRateLimiter.RecordFailure(c.Request.Context(), userID, c.ClientIP())
		}
		// Route through the user domain's bound sentinels (wrong old password,
		// weak/reused new password, etc.) instead of blindly echoing err.Error()
		// — a wrapped DB failure otherwise leaks its text under a bogus 400.
		response.MapError(c, err)
		return
	}
	h.mfaRateLimiter.Reset(c.Request.Context(), userID, c.ClientIP())

	// Credential rotated — invalidate every active session belonging to
	// this user in BOTH portal and console namespaces. The CURRENT session
	// is the one exception (otherwise the success response races a 401 from
	// the same request's middleware on a re-fetch). Caller's SPA still
	// needs to re-login on its next page transition because the session
	// cookie is one-shot in the surviving namespace and absent in the other.
	currentSID, _ := authn.GetSessionID(c)
	for _, ns := range []string{session.NamespacePortal, session.NamespaceConsole} {
		_ = h.sessionQuerier.DeleteAllByUserExcept(c.Request.Context(), ns, userID, currentSID)
	}

	response.OK(c, nil)
}

// setInitialPassword sets a first-time password for the authenticated user
// when their account has none (provisioned via an external IdP such as Lark).
// It needs no old password, there being none. The domain service refuses if a
// usable password already exists, forcing normal accounts through the
// old-password-verifying changePassword path instead.
func (h *SecurityHandler) setInitialPassword(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}

	var req SetPasswordRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}

	// A password is a lasting way in, so an account that holds a factor must
	// prove it first, as for removing one: otherwise a stolen session could
	// plant a password of its own. An account with neither factor nor password
	// has nothing to prove with: the session is its only credential, so there
	// that residual risk stays.
	anyFactor, _, err := h.secondFactors(c.Request.Context(), userID)
	if err != nil {
		response.InternalError(c, "mfa status check failed", err)
		return
	}
	if anyFactor && !authn.RequireFreshStepUpToRemoveFactor(c, func(c *gin.Context) bool {
		return h.stepUpAlreadyFresh(c, true)
	}) {
		return
	}

	if err := h.userQuerier.SetInitialPassword(c.Request.Context(), userID, req.NewPassword); err != nil {
		response.MapError(c, err)
		return
	}

	// No session purge: unlike a password rotation, no existing credential is
	// being invalidated, so the user's other external-IdP sessions stay valid.
	response.OK(c, nil)
}

// listMFA returns the user's enrolled MFA methods.
func (h *SecurityHandler) listMFA(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}

	items, err := h.mfaQuerier.ListMFA(c.Request.Context(), userID)
	if err != nil {
		response.InternalError(c, "failed to list mfa", err)
		return
	}

	response.OK(c, items)
}

// setupTOTP initiates TOTP enrollment.
func (h *SecurityHandler) setupTOTP(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}

	sid, _ := authn.GetSessionID(c)
	if sid == "" {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}
	if _, _, ok := h.requireFreshForNewFactor(c, userID); !ok {
		return
	}

	secret, qrURL, err := h.mfaQuerier.SetupTOTP(c.Request.Context(), userID, sid)
	if err != nil {
		response.MapError(c, err)
		return
	}

	response.OK(c, gin.H{
		"secret": secret,
		"qr_url": qrURL,
	})
}

// requireFreshForNewFactor gates TOTP enrolment through the shared enrolment
// gate (authn.EnrolGate): an account holding another factor must step up with
// it, and a factor-less account must step up with its password unless it has
// none to step up with. An account whose TOTP is already verified is not
// gated: setup then refuses on its own, and a verify is a code check against
// the existing factor, itself the proof.
//
// hadFactor reports whether the account held any factor before this request,
// hadTOTP whether TOTP was one of them.
func (h *SecurityHandler) requireFreshForNewFactor(c *gin.Context, userID int64) (hadFactor, hadTOTP, ok bool) {
	anyFactor, totp, err := h.secondFactors(c.Request.Context(), userID)
	if err != nil {
		response.InternalError(c, "mfa status check failed", err)
		return false, false, false
	}
	if totp {
		return true, true, true
	}
	gate := authn.EnrolGate{
		StepUpFresh:      func(c *gin.Context) bool { return h.stepUpAlreadyFresh(c, anyFactor) },
		LoginProof:       h.LoginProofForEnrolment,
		HasLocalPassword: h.hasLocalPasswordFn,
	}
	return anyFactor, false, gate.Allow(c, userID, anyFactor)
}

// verifyTOTP verifies a TOTP code to complete enrollment. Shares the
// brute-force counter with the login-flow MFA challenge so an attacker
// who already has a session can't grind codes here either.
func (h *SecurityHandler) verifyTOTP(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}

	var req VerifyTOTPRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}
	// Re-checked at verify, which is where the factor becomes live: the window
	// may have lapsed since setup.
	hadFactor, hadTOTP, ok := h.requireFreshForNewFactor(c, userID)
	if !ok {
		return
	}
	sid, _ := authn.GetSessionID(c)

	ip := c.ClientIP()
	if err := h.mfaRateLimiter.Check(c.Request.Context(), userID, ip); err != nil {
		var rle *authn.MFARateLimitError
		if errors.As(err, &rle) {
			c.Header("Retry-After", strconv.Itoa(int(rle.RetryAfter.Seconds())))
		}
		response.Error(c, http.StatusTooManyRequests, errcode.NumTooManyAttempts, "mfa rate limited", err.Error())
		return
	}

	// An active factor is re-verified; otherwise this is the one place a
	// pending enrollment can be activated, by the session that started it.
	var err error
	if hadTOTP {
		err = h.mfaQuerier.VerifyTOTP(c.Request.Context(), userID, req.Code)
	} else {
		err = h.mfaQuerier.ActivateTOTP(c.Request.Context(), userID, sid, req.Code)
	}
	if err != nil {
		if errors.Is(err, user.ErrMFANotEnrolled) {
			// Nothing was guessed: there is no secret to guess against. The
			// enrollment expired, was replaced, or belongs to another session.
			response.BadRequest(c, errcode.NumInvalidInput, "totp enrollment expired, start again")
			return
		}
		h.mfaRateLimiter.RecordFailure(c.Request.Context(), userID, ip)
		if errors.Is(err, user.ErrMFACodeReused) {
			// Common right after scanning: the same code was just used to finish a
			// previous step. Tell the user to wait for the next one instead of the
			// misleading "invalid code".
			response.BadRequest(c, errcode.NumTOTPCodeReused, "totp code already used, wait for the next one")
			return
		}
		response.BadRequest(c, errcode.NumInvalidInput, "invalid totp code")
		return
	}
	h.mfaRateLimiter.Reset(c.Request.Context(), userID, ip)

	// Re-verifying the TOTP the account already had is a factor proof, so it
	// opens the sudo window. Best-effort. Enrolling a factor (first or
	// additional) is not: the code only proves the new secret, which whoever
	// drives the session chose. It leaves the session's own window alone; a
	// first factor also ends every window opened before it.
	if hadTOTP {
		_ = h.sessionQuerier.MarkStepUpFresh(c.Request.Context(), h.namespace, sid)
	}
	if !hadFactor {
		h.sessionQuerier.ClearStepUpOfOthers(c.Request.Context(), userID, sid)
	}

	h.publish(c, event.MFAEnabled, map[string]any{
		"user_id": userID, "tenant_id": h.tenantID, "type": "totp",
	})

	response.OK(c, nil)
}

// deleteTOTP removes TOTP enrollment.
func (h *SecurityHandler) deleteTOTP(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}
	// Same gate as passkey removal: a stolen session must not be able to
	// strip the owner's TOTP and enrol its own.
	if !authn.RequireFreshStepUpToRemoveFactor(c, h.StepUpFresh) {
		return
	}

	if err := h.mfaQuerier.DeleteTOTP(c.Request.Context(), userID); err != nil {
		if errors.Is(err, user.ErrMFAFactorNotFound) {
			response.MapError(c, err)
			return
		}
		response.InternalError(c, "failed to delete totp", err)
		return
	}

	h.publish(c, event.MFADisabled, map[string]any{
		"user_id": userID, "tenant_id": h.tenantID, "type": "totp",
	})

	response.OK(c, nil)
}

// listIdentities returns the user's linked identity providers.
func (h *SecurityHandler) listIdentities(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}

	items, err := h.identityQuerier.ListIdentities(c.Request.Context(), userID)
	if err != nil {
		response.InternalError(c, "failed to list identities", err)
		return
	}

	response.OK(c, items)
}

// listSessions returns the user's active sessions.
func (h *SecurityHandler) listSessions(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}

	items, err := h.sessionQuerier.ListSessions(c.Request.Context(), h.namespace, userID)
	if err != nil {
		response.InternalError(c, "failed to list sessions", err)
		return
	}

	response.OK(c, items)
}

// deleteSession revokes a specific session.
func (h *SecurityHandler) deleteSession(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}

	sid := c.Param("sid")
	if sid == "" {
		response.BadRequest(c, errcode.NumBadRequest, "missing session id")
		return
	}

	if err := h.sessionQuerier.DeleteSession(c.Request.Context(), h.namespace, sid, userID); err != nil {
		response.InternalError(c, "failed to delete session", err)
		return
	}

	h.publish(c, event.SessionKicked, map[string]any{
		"user_id": userID, "session_id": sid, "tenant_id": h.tenantID,
	})

	response.OK(c, nil)
}
