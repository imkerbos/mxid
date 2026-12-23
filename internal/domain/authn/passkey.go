package authn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/mfaerr"
	"github.com/imkerbos/mxid/pkg/response"
	"github.com/imkerbos/mxid/pkg/session"
	"github.com/imkerbos/mxid/pkg/tenantscope"
)

// PasskeyVerifier is the seam to the passkey (WebAuthn) domain. The engine
// never sees credentials or relying-party configuration: it hands over the
// user it has already established (from the MFA challenge or the session) and
// an opaque binding, and gets back a ceremony to relay or a verdict.
type PasskeyVerifier interface {
	// Has reports whether the user holds at least one passkey.
	Has(ctx context.Context, userID int64) (bool, error)
	// Available reports whether passkeys can be used in this session
	// namespace (a relying party resolves for it).
	Available(ctx context.Context, namespace string) bool
	// BeginLogin starts an assertion for userID, bound to binding.
	BeginLogin(ctx context.Context, namespace string, userID int64, binding string) (ceremony string, options any, err error)
	// FinishLogin verifies the browser's assertion against the ceremony.
	FinishLogin(ctx context.Context, namespace string, userID int64, binding, ceremony string, credential []byte) error
	// IsVerificationFailure reports whether err is a refusal of the response
	// itself — the outcome that counts as a wrong second factor.
	IsVerificationFailure(err error) bool
	// BeginFederated / FinishFederated run an assertion for a parked federated
	// sign-in, under a ceremony kind of their own (purpose is one of the
	// PasskeyPurposeFederated* values).
	BeginFederated(ctx context.Context, purpose, namespace string, userID int64, binding string) (ceremony string, options any, err error)
	FinishFederated(ctx context.Context, purpose, namespace string, userID int64, binding, ceremony string, credential []byte) error
}

// Federated passkey purposes. The value doubles as the passkey ceremony kind
// and as the binding prefix, so a ceremony begun for one parked step cannot
// finish another, nor the local login MFA step or a step-up.
const (
	// PasskeyPurposeFederatedMFA answers the MFA step of a federated login
	// that MFA policy parked (the ext_mfa token).
	PasskeyPurposeFederatedMFA = "ext_mfa"
	// PasskeyPurposeFederatedLink proves ownership of the existing account a
	// federated identity matched, before it is linked (the ext_link token).
	PasskeyPurposeFederatedLink = "ext_link"
)

// MFAMethodWebAuthn is the login MFA method name for a passkey.
const MFAMethodWebAuthn = "webauthn"

// ErrPasskeyUnavailable — passkeys cannot be used on this surface (no
// relying party resolves) or the verifier is not wired.
// Aliased to pkg/mfaerr so the external-IdP handlers can branch on it.
var ErrPasskeyUnavailable = mfaerr.ErrPasskeyUnavailable

// passkeyFinishBodyLimit caps the finish bodies on the pre-auth routes; same
// bound as the passkey domain's own finish routes.
const passkeyFinishBodyLimit = 64 << 10

// SetPasskeyVerifier wires the passkey domain. nil leaves passkeys off: no
// user is then considered to hold one, and the webauthn routes refuse.
func (e *Engine) SetPasskeyVerifier(v PasskeyVerifier) { e.passkeys = v }

// PasskeyAvailable reports whether passkeys can be used in namespace.
func (e *Engine) PasskeyAvailable(ctx context.Context, namespace string) bool {
	return e.passkeys != nil && e.passkeys.Available(ctx, namespace)
}

// loginMFAMethods lists what the MFA step can be answered with. "webauthn" is
// offered only where a relying party resolves; a passkey-only account on a
// surface without one still gets mfa_required (fail closed) and can answer
// with a backup code through /auth/mfa/verify.
func (e *Engine) loginMFAMethods(ctx context.Context, namespace string, hasTOTP, hasPasskey bool) []string {
	methods := make([]string, 0, 2)
	if hasTOTP {
		methods = append(methods, StepUpMethodTOTP)
	}
	if hasPasskey && e.PasskeyAvailable(ctx, namespace) {
		methods = append(methods, MFAMethodWebAuthn)
	}
	return methods
}

// mfaBinding ties a login ceremony to the MFA challenge it answers.
func mfaBinding(challenge string) string { return "mfa:" + challenge }

// stepUpBinding ties a step-up ceremony to the session it refreshes.
func stepUpBinding(sessionID string) string { return "stepup:" + sessionID }

// BeginPasskeyMFA starts the passkey answer to a pending login MFA challenge.
// The challenge is read, not consumed: the user may still fall back to a TOTP
// code. The user comes from the challenge, never from the request.
func (e *Engine) BeginPasskeyMFA(ctx context.Context, namespace, challenge string) (string, any, error) {
	if e.passkeys == nil {
		return "", nil, ErrPasskeyUnavailable
	}
	payload, err := e.peekMFAChallenge(ctx, challenge)
	if err != nil {
		return "", nil, err
	}
	if payload.Namespace != namespace {
		return "", nil, ErrMFAChallengeNotFound
	}
	if payload.TenantID > 0 {
		ctx = tenantscope.WithTenant(ctx, payload.TenantID)
	}
	if err := e.mfaRateLimiter.Check(ctx, payload.UserID, payload.ClientIP); err != nil {
		return "", nil, err
	}
	if !e.passkeys.Available(ctx, namespace) {
		return "", nil, ErrPasskeyUnavailable
	}
	ceremony, options, err := e.passkeys.BeginLogin(ctx, namespace, payload.UserID, mfaBinding(challenge))
	if err != nil {
		if errors.Is(err, ErrPasskeyUnavailable) {
			return "", nil, ErrPasskeyUnavailable
		}
		if e.passkeys.IsVerificationFailure(err) {
			return "", nil, ErrMFAVerifyFailed
		}
		return "", nil, fmt.Errorf("begin passkey mfa: %w", err)
	}
	return ceremony, options, nil
}

// VerifyPasskeyMFA completes a login with a passkey assertion. It consumes the
// MFA challenge first, exactly like VerifyMFAChallenge: a failed attempt has
// spent it and the client restarts the login, as after a wrong code. A
// refused assertion counts against the same MFA rate limiter and leaves the
// same login-failed trail; a good one completes the login through the same
// path a correct TOTP code takes.
func (e *Engine) VerifyPasskeyMFA(ctx context.Context, namespace, challenge, ceremony string, credential []byte) (*LoginResponse, error) {
	if e.mfaVerifier == nil || e.passkeys == nil {
		return nil, ErrPasskeyUnavailable
	}
	payload, err := e.consumeMFAChallenge(ctx, challenge)
	if err != nil {
		return nil, err
	}
	if payload.Namespace != namespace {
		return nil, ErrMFAChallengeNotFound
	}
	if payload.TenantID > 0 {
		ctx = tenantscope.WithTenant(ctx, payload.TenantID)
	}
	if err := e.mfaRateLimiter.Check(ctx, payload.UserID, payload.ClientIP); err != nil {
		return nil, err
	}
	if err := e.passkeys.FinishLogin(ctx, namespace, payload.UserID, mfaBinding(challenge), ceremony, credential); err != nil {
		// The relying party stopped resolving after begin (a settings change):
		// the same 403 begin gives, not an internal error, and not a wrong answer.
		if errors.Is(err, ErrPasskeyUnavailable) {
			return nil, ErrPasskeyUnavailable
		}
		if !e.passkeys.IsVerificationFailure(err) {
			return nil, fmt.Errorf("finish passkey mfa: %w", err)
		}
		e.mfaRateLimiter.RecordFailure(ctx, payload.UserID, payload.ClientIP)
		e.publishMFAFailure(ctx, payload, "passkey verification failed")
		return nil, ErrMFAVerifyFailed
	}
	e.mfaRateLimiter.Reset(ctx, payload.UserID, payload.ClientIP)
	return e.completeMFALogin(ctx, payload)
}

// BeginPasskeyStepUp starts a passkey step-up for an authenticated session.
func (e *Engine) BeginPasskeyStepUp(ctx context.Context, namespace, sessionID string, userID int64, clientIP string) (string, any, error) {
	if e.passkeys == nil || !e.passkeys.Available(ctx, namespace) {
		return "", nil, ErrPasskeyUnavailable
	}
	if err := e.mfaRateLimiter.Check(ctx, userID, clientIP); err != nil {
		return "", nil, err
	}
	ceremony, options, err := e.passkeys.BeginLogin(ctx, namespace, userID, stepUpBinding(sessionID))
	if err != nil {
		if errors.Is(err, ErrPasskeyUnavailable) {
			return "", nil, ErrPasskeyUnavailable
		}
		if e.passkeys.IsVerificationFailure(err) {
			return "", nil, ErrMFAVerifyFailed
		}
		return "", nil, fmt.Errorf("begin passkey step-up: %w", err)
	}
	return ceremony, options, nil
}

// VerifyPasskeyStepUp checks a passkey assertion for a step-up. Rate-limited
// on the same per-user+IP counters as the TOTP step-up.
func (e *Engine) VerifyPasskeyStepUp(ctx context.Context, namespace, sessionID string, userID int64, clientIP, ceremony string, credential []byte) error {
	if e.passkeys == nil {
		return ErrPasskeyUnavailable
	}
	if err := e.mfaRateLimiter.Check(ctx, userID, clientIP); err != nil {
		return err
	}
	if err := e.passkeys.FinishLogin(ctx, namespace, userID, stepUpBinding(sessionID), ceremony, credential); err != nil {
		if errors.Is(err, ErrPasskeyUnavailable) {
			return ErrPasskeyUnavailable
		}
		if !e.passkeys.IsVerificationFailure(err) {
			return fmt.Errorf("finish passkey step-up: %w", err)
		}
		e.mfaRateLimiter.RecordFailure(ctx, userID, clientIP)
		return ErrMFAVerifyFailed
	}
	e.mfaRateLimiter.Reset(ctx, userID, clientIP)
	return nil
}

// federatedBinding ties a federated ceremony to the parked token it answers.
func federatedBinding(purpose, pendingToken string) string { return purpose + ":" + pendingToken }

func validFederatedPurpose(purpose string) bool {
	return purpose == PasskeyPurposeFederatedMFA || purpose == PasskeyPurposeFederatedLink
}

// FederatedMFAMethods lists what the MFA step of a parked federated login can
// be answered with, the same way the local login's MFA methods are computed.
// The caller has passed this account's federated first factor. Federated
// sign-ins always land in the portal namespace.
func (e *Engine) FederatedMFAMethods(ctx context.Context, userID int64) ([]string, error) {
	hasTOTP, hasPasskey, err := e.mfaFactors(ctx, userID)
	if err != nil {
		return nil, err
	}
	return e.loginMFAMethods(ctx, session.NamespacePortal, hasTOTP, hasPasskey), nil
}

// FederatedLinkPasskeyOffered reports whether the identity-link step takes a
// passkey. It depends on the surface only: the caller has proved nothing yet,
// and an answer that varied with the matched account would tell them whether
// it holds a passkey.
func (e *Engine) FederatedLinkPasskeyOffered(ctx context.Context) bool {
	return e.PasskeyAvailable(ctx, session.NamespacePortal)
}

// BeginPasskeyFederated starts a passkey answer to a parked federated step.
// userID comes from the parked state, never from the request; the parked
// token is not consumed here (the caller only peeks it), so a cancelled
// prompt leaves the TOTP path open. Checked against the same per-user+IP
// limiter the federated TOTP verify uses (VerifyStepUp).
func (e *Engine) BeginPasskeyFederated(ctx context.Context, purpose, pendingToken string, userID int64, clientIP string) (string, any, error) {
	if !validFederatedPurpose(purpose) || pendingToken == "" {
		return "", nil, ErrMFAVerifyFailed
	}
	if e.passkeys == nil || !e.passkeys.Available(ctx, session.NamespacePortal) {
		return "", nil, ErrPasskeyUnavailable
	}
	if err := e.mfaRateLimiter.Check(ctx, userID, clientIP); err != nil {
		return "", nil, err
	}
	ceremony, options, err := e.passkeys.BeginFederated(ctx, purpose, session.NamespacePortal, userID, federatedBinding(purpose, pendingToken))
	if err != nil {
		if errors.Is(err, ErrPasskeyUnavailable) {
			return "", nil, ErrPasskeyUnavailable
		}
		if e.passkeys.IsVerificationFailure(err) {
			return "", nil, ErrMFAVerifyFailed
		}
		return "", nil, fmt.Errorf("begin federated passkey: %w", err)
	}
	return ceremony, options, nil
}

// VerifyPasskeyFederated checks the assertion for a parked federated step. A
// refused assertion is recorded on the same limiter a wrong federated TOTP
// code is, and returns the same ErrMFAVerifyFailed.
func (e *Engine) VerifyPasskeyFederated(ctx context.Context, purpose, pendingToken string, userID int64, clientIP, ceremony string, credential []byte) error {
	if !validFederatedPurpose(purpose) || pendingToken == "" {
		return ErrMFAVerifyFailed
	}
	if e.passkeys == nil {
		return ErrPasskeyUnavailable
	}
	if err := e.mfaRateLimiter.Check(ctx, userID, clientIP); err != nil {
		return err
	}
	if err := e.passkeys.FinishFederated(ctx, purpose, session.NamespacePortal, userID, federatedBinding(purpose, pendingToken), ceremony, credential); err != nil {
		if errors.Is(err, ErrPasskeyUnavailable) {
			return ErrPasskeyUnavailable
		}
		if !e.passkeys.IsVerificationFailure(err) {
			return fmt.Errorf("finish federated passkey: %w", err)
		}
		e.mfaRateLimiter.RecordFailure(ctx, userID, clientIP)
		return ErrMFAVerifyFailed
	}
	e.mfaRateLimiter.Reset(ctx, userID, clientIP)
	return nil
}

// ---- HTTP ----

// PasskeyMFABeginRequest starts a passkey answer to a login MFA challenge.
type PasskeyMFABeginRequest struct {
	Challenge string `json:"challenge" binding:"required"`
}

// PasskeyBeginResponse carries the ceremony token and the options object for
// navigator.credentials.get().
type PasskeyBeginResponse struct {
	Ceremony string `json:"ceremony"`
	Options  any    `json:"options"`
}

// PasskeyMFAFinishRequest completes a login with a passkey.
type PasskeyMFAFinishRequest struct {
	Challenge  string          `json:"challenge" binding:"required"`
	Ceremony   string          `json:"ceremony" binding:"required"`
	Credential json.RawMessage `json:"credential" binding:"required"`
	Remember   bool            `json:"remember"`
}

// PasskeyStepUpFinishRequest completes a passkey step-up.
type PasskeyStepUpFinishRequest struct {
	Ceremony   string          `json:"ceremony" binding:"required"`
	Credential json.RawMessage `json:"credential" binding:"required"`
}

// bindPasskeyBody binds a JSON body under passkeyFinishBodyLimit.
func bindPasskeyBody(c *gin.Context, v any) bool {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, passkeyFinishBodyLimit)
	if err := c.ShouldBindJSON(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			response.Error(c, http.StatusRequestEntityTooLarge, errcode.NumBodyTooLarge, "request body too large", "")
			return false
		}
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return false
	}
	return true
}

func (h *Handler) passkeyMFABeginHandler(namespace string) gin.HandlerFunc {
	return func(c *gin.Context) {
		var req PasskeyMFABeginRequest
		if !bindPasskeyBody(c, &req) {
			return
		}
		ceremony, options, err := h.engine.BeginPasskeyMFA(c.Request.Context(), namespace, req.Challenge)
		if err != nil {
			h.writePasskeyError(c, err)
			return
		}
		response.OK(c, PasskeyBeginResponse{Ceremony: ceremony, Options: options})
	}
}

func (h *Handler) passkeyMFAFinishHandler(namespace, cookieName string) gin.HandlerFunc {
	return func(c *gin.Context) {
		var req PasskeyMFAFinishRequest
		if !bindPasskeyBody(c, &req) {
			return
		}
		loginResp, err := h.engine.VerifyPasskeyMFA(c.Request.Context(), namespace, req.Challenge, req.Ceremony, req.Credential)
		if err != nil {
			h.writePasskeyError(c, err)
			return
		}
		h.completeMFAResponse(c, namespace, cookieName, loginResp, MFAMethodWebAuthn, req.Remember)
	}
}

func (h *Handler) passkeyStepUpBeginHandler(namespace, cookieName string) gin.HandlerFunc {
	return func(c *gin.Context) {
		sess := h.stepUpSession(c, namespace, cookieName)
		if sess == nil {
			return
		}
		ceremony, options, err := h.engine.BeginPasskeyStepUp(c.Request.Context(), namespace, sess.ID, sess.UserID, c.ClientIP())
		if err != nil {
			h.writeStepUpPasskeyFailure(c, err)
			return
		}
		response.OK(c, PasskeyBeginResponse{Ceremony: ceremony, Options: options})
	}
}

func (h *Handler) passkeyStepUpFinishHandler(namespace, cookieName string) gin.HandlerFunc {
	return func(c *gin.Context) {
		sess := h.stepUpSession(c, namespace, cookieName)
		if sess == nil {
			return
		}
		var req PasskeyStepUpFinishRequest
		if !bindPasskeyBody(c, &req) {
			return
		}
		ctx := c.Request.Context()
		if err := h.engine.VerifyPasskeyStepUp(ctx, namespace, sess.ID, sess.UserID, c.ClientIP(), req.Ceremony, req.Credential); err != nil {
			h.writeStepUpPasskeyFailure(c, err)
			return
		}
		// Same refresh a correct TOTP step-up performs.
		if err := h.engine.SessionManager().MarkMFAVerified(ctx, namespace, sess.ID); err != nil {
			response.InternalError(c, "failed to record mfa verification", err)
			return
		}
		response.OK(c, nil)
	}
}

// writePasskeyError maps login-MFA passkey failures. A refused assertion is
// ErrMFAVerifyFailed and lands on the same 401 invalid-mfa-code a wrong TOTP
// code gets.
func (h *Handler) writePasskeyError(c *gin.Context, err error) {
	if errors.Is(err, ErrPasskeyUnavailable) {
		response.Forbidden(c, errcode.NumPasskeyUnavailable, "passkeys are not available here")
		return
	}
	h.handleAuthError(c, err)
}

// writeStepUpPasskeyFailure maps step-up passkey failures onto the step-up
// error contract (a refused proof is a 403, never a 401 — see
// writeStepUpFailure).
func (h *Handler) writeStepUpPasskeyFailure(c *gin.Context, err error) {
	if errors.Is(err, ErrPasskeyUnavailable) {
		response.Forbidden(c, errcode.NumPasskeyUnavailable, "passkeys are not available here")
		return
	}
	h.writeStepUpFailure(c, err)
}
