package authn

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/imkerbos/mxid/internal/domain/conditionalaccess"
	"github.com/imkerbos/mxid/pkg/auditctx"
	"github.com/imkerbos/mxid/pkg/crypto"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/ratelimit"
	"github.com/imkerbos/mxid/pkg/response"
	"github.com/imkerbos/mxid/pkg/session"
	"github.com/imkerbos/mxid/pkg/tenantscope"
)

// pinSessionTenant re-pins the request's std context to the resolved session's
// tenant so the gorm tenant-isolation plugin scopes any downstream DB read.
// These /auth/* handlers are registered before AuthMiddleware, so they do NOT
// inherit the middleware's tenant stamp and must set it themselves from the
// session they just validated.
func pinSessionTenant(c *gin.Context, tenantID int64) {
	if tenantID > 0 {
		c.Request = c.Request.WithContext(tenantscope.WithTenant(c.Request.Context(), tenantID))
	}
}

// Cookie names per namespace.
//
// The protocol cookie is shared by all SSO protocol handlers (OIDC/SAML/CAS)
// and is decoupled from the SPA session cookies: SPA logout MUST NOT remove
// the protocol session (OIDC spec §10 — RP-initiated logout is the only way
// to terminate SSO). The protocol cookie is set on successful login alongside
// the SPA cookie and removed only by the OIDC end_session_endpoint.
const (
	CookieConsole = "mxid_console_sid"
	CookiePortal  = "mxid_portal_sid"
	CookieProto   = "mxid_proto_sid"
	// CookieDevice carries the opaque device id for conditional-access device
	// recognition. Long-lived (180d) so a device stays recognised across
	// sessions; httpOnly so JS can't read it.
	CookieDevice = "mxid_device_id"
)

const deviceCookieMaxAge = 180 * 24 * 60 * 60

// LoginRequest is the API request for logging in.
//
// Remember=true upgrades the response cookies to persistent (explicit MaxAge
// = 30 days) so the user stays logged in across browser restarts. Default
// (false) leaves cookies as session cookies that vanish on browser close.
type LoginRequest struct {
	Username    string `json:"username" binding:"required"`
	Password    string `json:"password" binding:"required"`
	AuthType    string `json:"auth_type"`
	CaptchaID   string `json:"captcha_id"`
	CaptchaCode string `json:"captcha_code"`
	Remember    bool   `json:"remember"`
	// Tenant is the tenant code (e.g. "matrixplus") the portal user is
	// signing into. Optional — when empty falls back to the handler's
	// default tenant. Used by the multi-tenant portal where the same
	// MXID instance hosts multiple independent enterprises.
	Tenant string `json:"tenant"`
}

// rememberMeMaxAge is how long persistent session cookies survive when the
// caller opted into Remember Me, and the ceiling on the configured value (it
// matches setting.MaxRememberMeHours). Matches the Auth0 / Okta 30-day default.
const rememberMeMaxAge = 30 * 24 * 60 * 60

// CurrentUserResponse is returned by the /auth/me endpoint.
type CurrentUserResponse struct {
	UserID      int64  `json:"user_id,string"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	Avatar      string `json:"avatar"`
	Status      int    `json:"status"`
	// IsAdmin reports whether the user has any non-empty admin permission
	// — i.e. would the console route guard let them in. The portal SPA
	// uses this to decide whether to show the "switch to console" button.
	IsAdmin bool `json:"is_admin"`
}

// AdminChecker tells whether the given user holds enough permission to
// see the admin console. nil = assume false (legacy behaviour, no
// switch-to-console button rendered).
type AdminChecker func(ctx context.Context, tenantID, userID int64) bool

// TenantCodeResolver maps a tenant code (e.g. "matrixplus") to an int64 id.
// Returns 0 when not found.
type TenantCodeResolver func(ctx context.Context, code string) int64

// Handler serves authentication HTTP endpoints.
// LoginMethodGate returns an error when the requested auth_type is disabled
// by the admin. Implementations live in cmd/server/main.go and consult the
// settings DB. nil = no gating (legacy behaviour, password always allowed).
type LoginMethodGate func(ctx context.Context, authType string) error

// RememberMeProvider returns the configured remember-me cookie TTL in
// seconds. nil = legacy hardcoded 30-day default.
type RememberMeProvider func(ctx context.Context) int

// CAService is the conditional-access hook the login flow consults. nil
// disables it entirely (zero behaviour change). Implemented by the
// conditionalaccess.Service, wired in main.
type CAService interface {
	Assess(ctx context.Context, in conditionalaccess.AssessInput) (conditionalaccess.Assessment, error)
	RememberDevice(ctx context.Context, tenantID, userID int64, deviceID, userAgent string) error
}

type Handler struct {
	engine       *Engine
	captchaSvc   *CaptchaService
	tenantID     int64
	tenantByCode TenantCodeResolver
	cookieSecure bool
	cookieDomain string
	crossSite    bool // portal session cookie SameSite=None (form-fill extension)
	methodGate   LoginMethodGate
	rememberMe   RememberMeProvider
	adminCheck   AdminChecker
	ca           CAService
	// mfaEnrollRequired reports whether the MFA policy requires this user to
	// hold a factor. When true and the user has none, login flags the session
	// enroll-pending so the gate forces enrollment. nil = no mandatory enroll.
	mfaEnrollRequired func(ctx context.Context, tenantID, userID int64) bool
	// captchaThreshold returns the CaptchaAfterFailures policy value for the
	// tenant: captcha is demanded only once this client IP has accumulated
	// that many login failures. <=0 (or nil provider) keeps captcha required
	// on every attempt — the stricter default. Wired by main.go from the
	// security policy.
	captchaThreshold func(ctx context.Context, tenantID int64) int
	// globalLogout fans Single-Logout out to every downstream SP the user has
	// an active SSO session to (OIDC back-channel, SAML IdP-initiated, CAS SLO)
	// when they log out of the portal/console. nil = no SP fan-out (the local
	// MXID sessions are still torn down). Best-effort + non-blocking: each
	// protocol reads its participation index synchronously and POSTs to SPs on
	// detached goroutines, so a slow SP never delays the logout response.
	globalLogout func(ctx context.Context, tenantID, userID int64)
}

// SetCaptchaThresholdProvider wires the CaptchaAfterFailures lookup. nil keeps
// captcha mandatory on every login (strict). When the provider returns N>0,
// captcha is only enforced after the client IP has N recorded failures.
func (h *Handler) SetCaptchaThresholdProvider(f func(ctx context.Context, tenantID int64) int) {
	h.captchaThreshold = f
}

// SetConditionalAccess wires the adaptive-authentication service. nil keeps
// the login flow unchanged.
func (h *Handler) SetConditionalAccess(ca CAService) { h.ca = ca }

// SetMFAEnrollGate wires the "must this user hold MFA?" check used to force
// enrollment at login. nil disables mandatory enrollment.
func (h *Handler) SetMFAEnrollGate(f func(ctx context.Context, tenantID, userID int64) bool) {
	h.mfaEnrollRequired = f
}

// SetAdminChecker wires the runtime "is this user a console-eligible
// admin?" lookup used by /auth/me to flag the switch-to-console button.
func (h *Handler) SetAdminChecker(c AdminChecker) { h.adminCheck = c }

// SetGlobalLogout wires the downstream SP Single-Logout fan-out invoked when a
// user logs out of the portal/console. nil leaves logout tearing down only the
// local MXID sessions (no SP notification).
func (h *Handler) SetGlobalLogout(f func(ctx context.Context, tenantID, userID int64)) {
	h.globalLogout = f
}

// SetLoginMethodGate wires the runtime "is this method enabled?" check
// that loginHandler runs before consuming password / captcha state.
func (h *Handler) SetLoginMethodGate(g LoginMethodGate) { h.methodGate = g }

// SetRememberMeProvider wires the runtime cookie TTL lookup for the
// "remember me" branch. Provider returns seconds; non-positive falls back
// to the static rememberMeMaxAge.
func (h *Handler) SetRememberMeProvider(p RememberMeProvider) { h.rememberMe = p }

// NewHandler creates a new auth handler.
func NewHandler(engine *Engine, captchaSvc *CaptchaService, tenantID int64, cookieSecure bool, cookieDomain string, crossSite bool) *Handler {
	return &Handler{
		engine:       engine,
		captchaSvc:   captchaSvc,
		tenantID:     tenantID,
		cookieSecure: cookieSecure,
		cookieDomain: cookieDomain,
		crossSite:    crossSite,
	}
}

// SetTenantResolver wires the multi-tenant lookup used by the LoginRequest.Tenant
// field. When nil the handler always falls back to the default tenant_id.
func (h *Handler) SetTenantResolver(r TenantCodeResolver) { h.tenantByCode = r }

// RegisterConsoleRoutes registers auth routes on the console API group.
func (h *Handler) RegisterConsoleRoutes(rg *gin.RouterGroup) {
	auth := rg.Group("/auth")
	{
		auth.GET("/captcha", h.captchaHandler())
		auth.POST("/login", h.loginHandler(session.NamespaceConsole, CookieConsole))
		auth.POST("/mfa/verify", h.verifyMFAHandler(session.NamespaceConsole, CookieConsole))
		auth.POST("/mfa/webauthn/begin", h.passkeyMFABeginHandler(session.NamespaceConsole))
		auth.POST("/mfa/webauthn/finish", h.passkeyMFAFinishHandler(session.NamespaceConsole, CookieConsole))
		auth.POST("/logout", h.logoutHandler(session.NamespaceConsole, CookieConsole))
		auth.GET("/me", h.meHandler(session.NamespaceConsole, CookieConsole))
		// Seamless SSO: derive a console session from the user's active portal
		// session (preferred — stays warm) or the shared proto SSO session.
		// Admin-gated — non-admins get 403 and fall back to login.
		auth.POST("/sso", h.ssoHandler(session.NamespaceConsole, CookieConsole, true, []ssoSource{
			{session.NamespacePortal, CookiePortal},
			{session.NamespaceProtocol, CookieProto},
		}))
		// Step-up: re-verify MFA on the current console session to clear a
		// high-risk operation's step_up_required gate.
		auth.GET("/step-up", h.stepUpMethodHandler(session.NamespaceConsole, CookieConsole))
		auth.POST("/step-up", h.stepUpHandler(session.NamespaceConsole, CookieConsole))
		auth.POST("/step-up/webauthn/begin", h.passkeyStepUpBeginHandler(session.NamespaceConsole, CookieConsole))
		auth.POST("/step-up/webauthn/finish", h.passkeyStepUpFinishHandler(session.NamespaceConsole, CookieConsole))
	}
}

// RegisterPortalRoutes registers auth routes on the portal API group.
func (h *Handler) RegisterPortalRoutes(rg *gin.RouterGroup) {
	auth := rg.Group("/auth")
	{
		auth.GET("/captcha", h.captchaHandler())
		auth.POST("/login", h.loginHandler(session.NamespacePortal, CookiePortal))
		auth.POST("/mfa/verify", h.verifyMFAHandler(session.NamespacePortal, CookiePortal))
		auth.POST("/mfa/webauthn/begin", h.passkeyMFABeginHandler(session.NamespacePortal))
		auth.POST("/mfa/webauthn/finish", h.passkeyMFAFinishHandler(session.NamespacePortal, CookiePortal))
		auth.POST("/logout", h.logoutHandler(session.NamespacePortal, CookiePortal))
		auth.GET("/me", h.meHandler(session.NamespacePortal, CookiePortal))
		// Seamless SSO: derive a portal session from the user's active console
		// session (e.g. switching back from console) or the shared proto SSO
		// session. Open to any authenticated identity.
		auth.POST("/sso", h.ssoHandler(session.NamespacePortal, CookiePortal, false, []ssoSource{
			{session.NamespaceConsole, CookieConsole},
			{session.NamespaceProtocol, CookieProto},
		}))
		// Step-up on the PORTAL session. Without this the sudo window could only
		// ever be opened by logging in again: the console route below refreshes
		// the console session, and portal-side step-up gates (the form-fill
		// extension's pair / credential reveal) read the portal one. Once the
		// window lapsed, every gated action was unsatisfiable until re-login.
		auth.GET("/step-up", h.stepUpMethodHandler(session.NamespacePortal, CookiePortal))
		auth.POST("/step-up", h.stepUpHandler(session.NamespacePortal, CookiePortal))
		auth.POST("/step-up/webauthn/begin", h.passkeyStepUpBeginHandler(session.NamespacePortal, CookiePortal))
		auth.POST("/step-up/webauthn/finish", h.passkeyStepUpFinishHandler(session.NamespacePortal, CookiePortal))
	}
}

// captchaHandler returns a gin.HandlerFunc that generates a new captcha.
func (h *Handler) captchaHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Issuance is rate-limited per client IP: without it an attacker can
		// pre-fetch captchas in bulk and have them solved offline, which turns
		// the gate into a queue rather than a cost.
		captcha, err := h.captchaSvc.GenerateFor(c.Request.Context(), c.ClientIP())
		if err != nil {
			var rle *ratelimit.RateLimitError
			if errors.As(err, &rle) {
				if rle.RetryAfter > 0 {
					c.Header("Retry-After", strconv.Itoa(int(rle.RetryAfter.Seconds())))
				}
				response.Error(c, http.StatusTooManyRequests, errcode.NumTooManyAttempts, "too many captcha requests", "")
				return
			}
			response.InternalError(c, "failed to generate captcha", err)
			return
		}
		response.OK(c, captcha)
	}
}

// loginHandler returns a gin.HandlerFunc for the given namespace and cookie name.
func (h *Handler) loginHandler(namespace, cookieName string) gin.HandlerFunc {
	return func(c *gin.Context) {
		var req LoginRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
			return
		}

		// Captcha gate. Policy CaptchaAfterFailures lets admins relax captcha
		// below a failure threshold (commercial default: prompt only after a
		// few bad attempts). When no provider is wired or the threshold is
		// <=0 we keep captcha mandatory on every attempt (stricter). Once the
		// client IP has crossed the threshold, captcha becomes required and a
		// missing/invalid one is rejected.
		requireCaptcha := true
		if h.captchaThreshold != nil {
			threshold := h.captchaThreshold(c.Request.Context(), h.tenantID)
			if threshold > 0 {
				requireCaptcha = h.engine.LoginFailureCount(c.Request.Context(), c.ClientIP()) >= threshold
			}
		}
		if requireCaptcha {
			// Trim first: a whitespace-only code is a missing code, not a guess.
			if req.CaptchaID == "" || strings.TrimSpace(req.CaptchaCode) == "" {
				// Was 40003, which the SPA renders as "that code was just used".
				response.BadRequest(c, errcode.NumCaptchaRequired, "captcha is required")
				return
			}
			if !h.captchaSvc.Verify(req.CaptchaID, req.CaptchaCode) {
				response.BadRequest(c, errcode.NumInputRejected, "invalid captcha")
				return
			}
		} else if req.CaptchaID != "" && req.CaptchaCode != "" {
			// Below threshold but the client still supplied a captcha — honor
			// it so a wrong one is still rejected (don't silently ignore).
			if !h.captchaSvc.Verify(req.CaptchaID, req.CaptchaCode) {
				response.BadRequest(c, errcode.NumInputRejected, "invalid captcha")
				return
			}
		}

		authType := req.AuthType
		if authType == "" {
			authType = LocalProviderType
		}

		// Login-method gate: admin can disable password / sms / magic-link
		// via the settings UI. We bounce here BEFORE consuming any captcha
		// quota so the user can retry on a different method without re-
		// fetching captcha. Implementations may be nil during early boot
		// or tests.
		if h.methodGate != nil {
			if err := h.methodGate(c.Request.Context(), authType); err != nil {
				// Was 40005, which the SPA renders as "that password matches a
				// recent one" — for a disabled login method.
				response.BadRequest(c, errcode.NumInvalidInput, err.Error())
				return
			}
		}

		// Resolve target tenant for this login attempt. Portal `?tenant=<code>`
		// becomes req.Tenant — when set we look it up via tenantByCode; the
		// fallback is the handler's default tenant (single-tenant deployments).
		effectiveTenant := h.tenantID
		if req.Tenant != "" && h.tenantByCode != nil {
			if tid := h.tenantByCode(c.Request.Context(), req.Tenant); tid > 0 {
				effectiveTenant = tid
			}
		}
		// Pin the resolved tenant onto the request context so the post-login
		// chain (conditional-access assess, remember-device, MFA-enroll check)
		// runs tenant-scoped — this route is mounted before AuthMiddleware so
		// nothing else sets the scope.
		pinSessionTenant(c, effectiveTenant)
		authReq := &AuthRequest{
			TenantID: effectiveTenant,
			AuthType: authType,
			Credentials: map[string]string{
				"username": req.Username,
				"password": req.Password,
			},
			ClientIP:  c.ClientIP(),
			UserAgent: c.Request.UserAgent(),
		}

		loginResp, err := h.engine.Login(c.Request.Context(), authReq, namespace)
		if err != nil {
			h.handleAuthError(c, err)
			return
		}

		// Password OK but second factor required — no cookies yet. Client
		// holds the challenge token and posts it back to /auth/mfa/verify
		// together with the TOTP code. The Remember flag is NOT carried
		// across the MFA step (challenge payload is intentionally minimal);
		// re-send it on the verify call.
		if loginResp.MFARequired {
			response.OK(c, loginResp)
			return
		}

		// Conditional access: this branch is a login WITHOUT a second factor
		// (the user has no TOTP, else MFARequired would be set). Assess the
		// login's risk — when a signal fires, the service audits it (A3:
		// allow-but-record, since there is no factor to challenge).
		deviceID := h.readOrMintDeviceID(c)
		if h.ca != nil && loginResp.UserID != 0 {
			_, _ = h.ca.Assess(c.Request.Context(), conditionalaccess.AssessInput{
				UserID:          loginResp.UserID,
				TenantID:        effectiveTenant,
				IP:              c.ClientIP(),
				UserAgent:       c.Request.UserAgent(),
				DeviceID:        deviceID,
				CanSecondFactor: false,
			})
		}

		h.finalizeLoginCookies(c, namespace, cookieName, loginResp, authType, req.Remember)
		h.rememberDevice(c, effectiveTenant, loginResp.UserID, deviceID)

		// Mandatory MFA enrollment: this branch means the user has no factor
		// (else MFA would have been required). If policy requires them to hold
		// one, flag the session so the enroll gate blocks everything but MFA
		// setup until they bind a factor.
		if h.mfaEnrollRequired != nil && loginResp.UserID != 0 &&
			h.mfaEnrollRequired(c.Request.Context(), effectiveTenant, loginResp.UserID) {
			_ = h.engine.SessionManager().SetEnrollPending(c.Request.Context(), namespace, loginResp.SessionID, true)
		}
		response.OK(c, loginResp)
	}
}

// VerifyMFARequest is the request body for the MFA challenge step.
//
// Challenge is the opaque token returned by /auth/login when mfa_required=true.
// Code is the 6-digit TOTP value from the user's authenticator app. Remember
// re-applies the persistent-cookie upgrade that /auth/login carried — it is
// intentionally NOT stored in the challenge payload (single source of truth =
// the client's intent at the moment they finish the login flow).
type VerifyMFARequest struct {
	Challenge string `json:"challenge" binding:"required"`
	Code      string `json:"code" binding:"required"`
	Remember  bool   `json:"remember"`
}

// verifyMFAHandler completes a login deferred by the MFA gate. Same response
// shape as /auth/login success — sets the SPA + proto cookies and returns
// the user info. On invalid code the challenge is already consumed; client
// must restart the password login.
func (h *Handler) verifyMFAHandler(namespace, cookieName string) gin.HandlerFunc {
	return func(c *gin.Context) {
		var req VerifyMFARequest
		if err := c.ShouldBindJSON(&req); err != nil {
			response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
			return
		}

		loginResp, err := h.engine.VerifyMFAChallenge(c.Request.Context(), req.Challenge, req.Code)
		if err != nil {
			h.handleAuthError(c, err)
			return
		}
		h.completeMFAResponse(c, namespace, cookieName, loginResp, "totp", req.Remember)
	}
}

// completeMFAResponse finishes the HTTP side of a login whose second factor
// was accepted. Shared by the TOTP and passkey routes so both set the same
// cookies, stamp the same step-up window and remember the device the same way.
func (h *Handler) completeMFAResponse(c *gin.Context, namespace, cookieName string, loginResp *LoginResponse, authType string, remember bool) {
	// Pin the resolved tenant so the post-verify device record write is
	// tenant-scoped (this route runs before AuthMiddleware).
	pinSessionTenant(c, loginResp.TenantID)

	h.finalizeLoginCookies(c, namespace, cookieName, loginResp, authType, remember)
	// The user just passed MFA at login — stamp the SPA session so an
	// immediate high-risk operation falls inside the step-up grace window.
	_ = h.engine.SessionManager().MarkMFAVerified(c.Request.Context(), namespace, loginResp.SessionID)
	// Recognise this device now that the user is fully authenticated, so a
	// future login from it isn't flagged new (and can skip MFA if policy
	// allows). LoginResponse carries TenantID for the device record.
	h.rememberDevice(c, loginResp.TenantID, loginResp.UserID, h.readOrMintDeviceID(c))
	response.OK(c, loginResp)
}

// finalizeLoginCookies sets the SPA + protocol session cookies for a fully
// authenticated login response (first-factor success or post-MFA success).
// Splitting this out lets /auth/login and /auth/mfa/verify share identical
// cookie semantics — including the "proto-session bridge failure is non-fatal"
// rule below.
func (h *Handler) finalizeLoginCookies(c *gin.Context, namespace, cookieName string, loginResp *LoginResponse, authType string, remember bool) {
	// Set SPA-scope session cookie (portal / console). Remember Me lengthens
	// the cookie AND the server-side session's absolute expiry to the same
	// remember-me TTL — extending only the cookie left it pointing at a session
	// the server had already dropped at the ordinary absolute timeout. The idle
	// timeout still applies to a remembered session.
	h.setSessionCookieWithRemember(c, cookieName, loginResp.SessionID, remember)
	var rememberTTL time.Duration
	if remember {
		rememberTTL = time.Duration(h.rememberMaxAge(c.Request.Context())) * time.Second
		// A failure leaves the session at the ordinary absolute timeout:
		// shorter than asked for, never longer, so it must not fail the login.
		_ = h.engine.SessionManager().ExtendAbsolute(c.Request.Context(), namespace, loginResp.SessionID, rememberTTL)
	}

	// Sessions owing a password change or MFA enrolment ARE bridged: the
	// protocol resolver treats any session with an open obligation as no
	// session at all, so no assertion, ticket or code is issued until the debt
	// is settled. Skipping the bridge here was a second, narrower copy of that
	// rule (it missed MFAEnrollPending) and it cost the user their SSO session
	// until the next login.
	//
	// Bridge to protocol-scope SSO session. Failure here MUST NOT block the
	// SPA login — the user is still authenticated for the SPA; they just
	// lose SSO short-circuit and will have to re-auth at /protocol/oidc/authorize
	// the next time an RP redirects.
	//
	// Stamp the proto-session with the EFFECTIVE login tenant (loginResp.TenantID,
	// resolved from ?tenant=<code>), NOT the handler's hardcoded default tenant.
	// Phase 2 only fixed the request-context scope (pinSessionTenant); the
	// PERSISTED proto-session row was still created with h.tenantID, so a user
	// logging into a non-default tenant got an SSO session keyed to the wrong
	// tenant — driving the cross-tenant SSO short-circuit read at
	// /protocol/oidc/authorize and SAML. Fall back to h.tenantID when the
	// response carries no tenant (legacy/default-tenant logins).
	protoTenantID := loginResp.TenantID
	if protoTenantID <= 0 {
		protoTenantID = h.tenantID
	}
	if protoSess, err := h.engine.SessionManager().Create(
		c.Request.Context(),
		session.NamespaceProtocol,
		loginResp.UserID,
		protoTenantID,
		c.ClientIP(),
		c.Request.UserAgent(),
		authType,
	); err == nil {
		if remember {
			_ = h.engine.SessionManager().ExtendAbsolute(c.Request.Context(), session.NamespaceProtocol, protoSess.ID, rememberTTL)
		}
		h.setProtoSessionCookieWithRemember(c, protoSess.ID, remember)
	}
}

// logoutHandler returns a gin.HandlerFunc for the given namespace and cookie name.
func (h *Handler) logoutHandler(namespace, cookieName string) gin.HandlerFunc {
	return func(c *gin.Context) {
		sessionID, err := c.Cookie(cookieName)
		if err != nil || sessionID == "" {
			response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
			return
		}

		// Get session to find user ID + tenant for a complete audit row.
		sess, sErr := h.engine.GetSession(c.Request.Context(), namespace, sessionID)
		var userID, tenantID int64
		if sErr == nil && sess != nil {
			userID = sess.UserID
			tenantID = sess.TenantID
			pinSessionTenant(c, tenantID)
		}

		// Fan Single-Logout out to every downstream SP the user is signed into,
		// BEFORE tearing down the local sessions — the OIDC fan-out reads the
		// protocol SSO session (deleted in the loop below) to find participating
		// RPs. Best-effort + non-blocking (each protocol POSTs on goroutines).
		if h.globalLogout != nil && userID != 0 {
			h.globalLogout(c.Request.Context(), tenantID, userID)
		}

		meta := LogoutMeta{TenantID: tenantID, IP: c.ClientIP(), UserAgent: c.Request.UserAgent()}
		if err := h.engine.Logout(c.Request.Context(), namespace, sessionID, userID, meta); err != nil {
			response.InternalError(c, "logout failed", err)
			return
		}

		// Clear cookie
		h.clearSessionCookie(c, cookieName)

		// SSO global logout: kill EVERY other session too — the other SPA
		// namespace AND the shared proto session — so no surviving cookie can
		// re-login any surface. The /auth/sso bridge re-mints an SPA session from
		// the proto one, and a separate portal session would keep portal logged
		// in. An EIAM logout ends the whole SSO session, not just the one SPA the
		// user clicked logout in.
		for _, other := range []struct{ ns, cookie string }{
			{session.NamespaceConsole, CookieConsole},
			{session.NamespacePortal, CookiePortal},
			{session.NamespaceProtocol, CookieProto},
		} {
			if other.cookie == cookieName {
				continue // the SPA being logged out was already handled above
			}
			if sid, e := c.Cookie(other.cookie); e == nil && sid != "" {
				_ = h.engine.Logout(c.Request.Context(), other.ns, sid, userID, meta)
				h.clearSessionCookie(c, other.cookie)
			}
		}

		response.OK(c, nil)
	}
}

// meHandler returns a gin.HandlerFunc for the current-user endpoint.
func (h *Handler) meHandler(namespace, cookieName string) gin.HandlerFunc {
	return func(c *gin.Context) {
		sessionID, err := c.Cookie(cookieName)
		if err != nil || sessionID == "" {
			response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
			return
		}

		sess, err := h.engine.GetSession(c.Request.Context(), namespace, sessionID)
		if err != nil {
			response.Unauthorized(c, errcode.NumUnauthenticated, "invalid session")
			return
		}
		pinSessionTenant(c, sess.TenantID)

		userInfo, err := h.engine.GetCurrentUser(c.Request.Context(), sess.UserID)
		if err != nil {
			response.InternalError(c, "failed to get user info", err)
			return
		}

		isAdmin := false
		if h.adminCheck != nil {
			isAdmin = h.adminCheck(c.Request.Context(), sess.TenantID, sess.UserID)
		}
		response.OK(c, &CurrentUserResponse{
			UserID:      userInfo.ID,
			Username:    userInfo.Username,
			DisplayName: userInfo.DisplayName,
			Avatar:      userInfo.Avatar,
			Status:      userInfo.Status,
			IsAdmin:     isAdmin,
		})
	}
}

// ssoSource is a place to look for an existing valid session to derive a new
// SPA session from — a (namespace, cookie) pair.
type ssoSource struct {
	namespace string
	cookie    string
}

// ssoHandler bridges an existing session into a fresh SPA session for the
// target namespace WITHOUT re-entering credentials — the mechanism behind
// seamless portal⇄console switching.
//
// It tries each source in order and uses the first VALID session as the
// identity. Sources list the SIBLING SPA session first (portal for a console
// bridge, console for a portal bridge), then the shared proto/SSO session.
//
// Why sibling-first: the proto session idle-expires independently (nothing
// Touch()es it after login), while the SPA the user is actively viewing keeps
// its session warm. Deriving from the sibling makes the switch survive a
// proto session that idle-died under an otherwise-active login — the exact
// failure seen in the wild (portal polling kept mxid_portal_sid alive; the
// untouched mxid_proto_sid expired at 30m → bridge 401 → spurious re-login).
//
// requireAdmin gates the console target — only AdminChecker-approved users get
// a console session; others get 403 and the SPA falls back to the login form.
// The minted session is non-persistent and carries its own idle/absolute
// lifetime. AuthType is carried forward, preserving the step-up hook.
func (h *Handler) ssoHandler(targetNS, targetCookie string, requireAdmin bool, sources []ssoSource) gin.HandlerFunc {
	return func(c *gin.Context) {
		var src *session.Session
		for _, s := range sources {
			id, err := c.Cookie(s.cookie)
			if err != nil || id == "" {
				continue
			}
			if sess, err := h.engine.GetSession(c.Request.Context(), s.namespace, id); err == nil && sess != nil {
				src = sess
				break
			}
		}
		if src == nil {
			response.Unauthorized(c, errcode.NumUnauthenticated, "no valid session to bridge")
			return
		}
		pinSessionTenant(c, src.TenantID)

		if requireAdmin {
			if h.adminCheck == nil || !h.adminCheck(c.Request.Context(), src.TenantID, src.UserID) {
				response.Forbidden(c, errcode.NumForbiddenScope, "not authorized for console")
				return
			}
		}

		spaSess, err := h.engine.SessionManager().Create(
			c.Request.Context(),
			targetNS,
			src.UserID,
			src.TenantID,
			c.ClientIP(),
			c.Request.UserAgent(),
			src.AuthType,
		)
		if err != nil {
			response.InternalError(c, "failed to establish session", err)
			return
		}

		// Inherit the source session's step-up (sudo) freshness. Without this a
		// portal session bridged from an MFA-authenticated console session was born
		// step-up-stale, so portal actions that require a fresh step-up (the
		// form-fill extension's pair / credential reveal) could never be satisfied
		// — the user had no way to step-up on the derived session. Carry the exact
		// timestamp and proof so the window is preserved, never extended or
		// upgraded: bridging a session proves nothing by itself.
		_ = h.engine.SessionManager().CarryStepUp(c.Request.Context(), targetNS, spaSess.ID, src)

		h.setSessionCookieWithRemember(c, targetCookie, spaSess.ID, false)
		response.OK(c, nil)
	}
}

// StepUpRequest carries the proof submitted for a step-up challenge. Exactly
// one of the two is used, decided by the server from what the account has (see
// Engine.StepUpMethod) — never by what the client chose to send, or an enrolled
// user could downgrade their own second factor to a password.
type StepUpRequest struct {
	Code     string `json:"code"`
	Password string `json:"password"`
}

// StepUpMethodResponse tells the SPA which challenge to render.
//
// Method is the single proof the pre-passkey SPA reads; it is unchanged for
// every account that existed before passkeys ("totp" whenever TOTP is
// enrolled). Methods lists every proof the account can answer with here, and
// Passkey says whether the passkey step-up routes will accept this session.
// BackupCodes says whether an unused backup code is left (true when unknown).
type StepUpMethodResponse struct {
	Method      string   `json:"method"`
	Methods     []string `json:"methods"`
	Passkey     bool     `json:"passkey"`
	BackupCodes bool     `json:"backup_codes"`
}

// stepUpSession resolves and validates the session behind a step-up request,
// pinning its tenant for the downstream lookups. Returns nil after writing the
// 401 when there is no usable session.
//
// It also stamps the audit actor. These /auth/* routes are registered before
// AuthMiddleware, so nothing else identifies the caller — and the catch-all
// audit middleware would otherwise file a step-up (a security-relevant re-auth)
// against an anonymous actor.
func (h *Handler) stepUpSession(c *gin.Context, namespace, cookieName string) *session.Session {
	sid, err := c.Cookie(cookieName)
	if err != nil || sid == "" {
		response.Unauthorized(c, errcode.NumUnauthenticated, "authentication required")
		return nil
	}
	sess, err := h.engine.GetSession(c.Request.Context(), namespace, sid)
	if err != nil {
		response.Unauthorized(c, errcode.NumUnauthenticated, "invalid or expired session")
		return nil
	}
	pinSessionTenant(c, sess.TenantID)
	actorType := auditctx.TypeUser
	if namespace == session.NamespaceConsole {
		actorType = auditctx.TypeAdmin
	}
	c.Request = c.Request.WithContext(auditctx.With(c.Request.Context(), auditctx.Actor{
		ActorID:   sess.UserID,
		ActorType: actorType,
		// Left to the audit service's name resolver — the session carries no
		// username, and resolving one here would cost a lookup per request.
		ActorName: "",
		TenantID:  sess.TenantID,
		SessionID: sess.ID,
		IP:        c.ClientIP(),
		UserAgent: c.Request.UserAgent(),
	}))
	return sess
}

// stepUpMethodHandler reports which proof this session will be challenged for,
// so the SPA can render the right prompt (a TOTP box or a password box) before
// the user types anything.
func (h *Handler) stepUpMethodHandler(namespace, cookieName string) gin.HandlerFunc {
	return func(c *gin.Context) {
		sess := h.stepUpSession(c, namespace, cookieName)
		if sess == nil {
			return
		}
		ctx := c.Request.Context()
		method := h.engine.StepUpMethod(ctx, sess.TenantID, sess.UserID)
		passkey := false
		methods := []string{}
		switch method {
		case StepUpMethodTOTP, StepUpMethodWebAuthn:
			if method == StepUpMethodTOTP {
				methods = append(methods, StepUpMethodTOTP)
			}
			if h.engine.passkeys != nil && h.engine.PasskeyAvailable(ctx, namespace) {
				if has, err := h.engine.passkeys.Has(ctx, sess.UserID); err == nil && has {
					passkey = true
					methods = append(methods, StepUpMethodWebAuthn)
				}
			}
		case StepUpMethodPassword:
			methods = append(methods, StepUpMethodPassword)
		}
		response.OK(c, StepUpMethodResponse{
			Method: method, Methods: methods, Passkey: passkey,
			BackupCodes: h.engine.HasBackupCodes(ctx, sess.UserID),
		})
	}
}

// stepUpHandler re-verifies the user on their existing session and refreshes
// MFAVerifiedAt, so subsequent high-risk operations fall inside the grace
// window without another prompt. The user must already hold a valid session
// (the SPA calls this after a high-risk op returns step_up_required).
//
// The challenge is whatever the account can actually answer:
//
//   - TOTP (or a backup code) when a factor is enrolled — the strong proof, and
//     the only one accepted in that case.
//   - the account password when no factor is enrolled. Demanding MFA from an
//     account that has none made every step-up-gated feature permanently
//     unreachable; re-typing the password is still a real barrier to someone
//     holding only a stolen session cookie, and matches GitHub/Google sudo mode.
//   - nothing, for an external-IdP account with neither: those get
//     mfa_enroll_required, which the SPA turns into the enrollment screen.
//
// Reuses the same verifier and rate limiter as login in both cases.
func (h *Handler) stepUpHandler(namespace, cookieName string) gin.HandlerFunc {
	return func(c *gin.Context) {
		sess := h.stepUpSession(c, namespace, cookieName)
		if sess == nil {
			return
		}

		var req StepUpRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
			return
		}

		ctx := c.Request.Context()
		mark := h.engine.SessionManager().MarkMFAVerified
		switch h.engine.StepUpMethod(ctx, sess.TenantID, sess.UserID) {
		case StepUpMethodTOTP:
			if req.Code == "" {
				response.BadRequest(c, errcode.NumTOTPRequired, "totp code required")
				return
			}
			if err := h.engine.VerifyStepUp(ctx, sess.UserID, c.ClientIP(), req.Code); err != nil {
				h.writeStepUpFailure(c, err)
				return
			}
		case StepUpMethodWebAuthn:
			// A passkey-only account answers with a passkey through the
			// /step-up/webauthn routes. A code here can only be one of its
			// backup codes, which VerifyStepUp already accepts.
			if req.Code == "" {
				response.BadRequest(c, errcode.NumPasskeyRequired, "use a passkey for this step-up")
				return
			}
			if err := h.engine.VerifyStepUp(ctx, sess.UserID, c.ClientIP(), req.Code); err != nil {
				h.writeStepUpFailure(c, err)
				return
			}
		case StepUpMethodPassword:
			if req.Password == "" {
				response.BadRequest(c, errcode.NumInvalidInput, "password required")
				return
			}
			if err := h.engine.VerifyPasswordStepUp(ctx, sess.TenantID, sess.UserID, c.ClientIP(), req.Password); err != nil {
				h.writeStepUpFailure(c, err)
				return
			}
			mark = h.engine.SessionManager().MarkPasswordVerified
		default:
			// Nothing to challenge against. Enrolling a factor is the only way
			// forward, and the SPA already owns that flow.
			response.Forbidden(c, errcode.NumMFAEnrollRequired, "mfa enrollment required for this operation")
			return
		}

		if err := mark(ctx, namespace, sess.ID); err != nil {
			response.InternalError(c, "failed to record mfa verification", err)
			return
		}
		response.OK(c, nil)
	}
}

// writeStepUpFailure reports a failed step-up challenge. A wrong code or
// password here is NOT an authentication failure — the session is valid and
// stays valid — so it must not answer 401: the SPAs treat any 401 as "your
// session died" and bounce the user to the login screen, losing whatever they
// were doing. (That is exactly what happened to form-fill users: a step-up
// refusal logged them out instead of prompting.) Everything else (rate limit,
// lockout, misconfiguration) keeps its usual mapping.
func (h *Handler) writeStepUpFailure(c *gin.Context, err error) {
	// Correct code, already spent this window. Its own localized sentence
	// ("wait for the next one") — telling this user their code is wrong sends
	// them to re-read digits that were right.
	if errors.Is(err, ErrMFACodeReused) {
		response.Error(c, http.StatusForbidden, errcode.NumTOTPCodeReused, "totp code already used, wait for the next one", "")
		return
	}
	if errors.Is(err, ErrMFAVerifyFailed) || errors.Is(err, ErrAuthFailed) {
		// Localized code: the SPA renders its own sentence. One code for both
		// proofs on purpose — telling the user WHICH of the two they got wrong
		// adds nothing (the prompt only ever showed them one) and the server
		// message would otherwise reach a Chinese-locale user in English.
		response.Error(c, http.StatusForbidden, errcode.NumStepUpVerifyFailed, "step-up verification failed", "")
		return
	}
	h.handleAuthError(c, err)
}

// setSessionCookieWithRemember writes the SPA session cookie: 24h without
// Remember Me, the configured remember-me TTL with it. Both are persistent
// cookies; what bounds the login is the server-side session they point at.
//
// SameSite=Lax is the CSRF baseline: top-level GET navigations still carry
// the cookie (so SSO bounces work) but cross-site form POSTs / fetches do
// not. Combined with the CSRF middleware's Origin check this is defense in
// depth against the classic forged-form attack.
func (h *Handler) setSessionCookieWithRemember(c *gin.Context, name, value string, remember bool) {
	maxAge := 86400 // 24h default for active session
	if remember {
		maxAge = h.rememberMaxAge(c.Request.Context())
	}
	secure := h.cookieSecure
	sameSite := http.SameSiteLaxMode
	// Opt-in: the PORTAL session cookie goes SameSite=None so the form-fill
	// browser extension can send it on its cross-site fetch to reveal. None
	// mandates Secure, so force it. Console cookie stays Lax (never cross-site).
	if h.crossSite && name == CookiePortal {
		sameSite = http.SameSiteNoneMode
		secure = true
	}
	c.SetSameSite(sameSite)
	c.SetCookie(name, value, maxAge, "/", h.cookieDomain, secure, true)
}

// setProtoSessionCookieWithRemember writes the protocol-scope cookie with
// extended TTL when remember=true. Mirrors the SPA cookie's persistence so
// SSO continues to short-circuit re-auth across browser restarts for users
// who opted in.
//
// Stays SameSite=Lax: the proto cookie is read inside top-level redirects
// from RPs to /protocol/oidc/authorize and /protocol/saml/sso (GET / 302
// flow). Strict would break SSO when the user clicks an RP link.
func (h *Handler) setProtoSessionCookieWithRemember(c *gin.Context, value string, remember bool) {
	maxAge := 24 * 60 * 60
	if remember {
		maxAge = h.rememberMaxAge(c.Request.Context())
	}
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(CookieProto, value, maxAge, "/", h.cookieDomain, h.cookieSecure, true)
}

// rememberMaxAge returns the runtime-configured remember-me cookie TTL in
// seconds. Falls back to the static rememberMeMaxAge constant when no
// provider is wired or the provider returns a non-positive value.
//
// Capped at rememberMeMaxAge: saving the setting is bounded, but a value stored
// before that bound existed would otherwise extend server sessions past it.
func (h *Handler) rememberMaxAge(ctx context.Context) int {
	if h.rememberMe != nil {
		if v := h.rememberMe(ctx); v > 0 {
			return min(v, rememberMeMaxAge)
		}
	}
	return rememberMeMaxAge
}

// clearSessionCookie removes the session cookie.
//
// SameSite attribute must match the original Set-Cookie for browsers to
// reliably target the same cookie for deletion.
func (h *Handler) clearSessionCookie(c *gin.Context, name string) {
	secure := h.cookieSecure
	sameSite := http.SameSiteLaxMode
	// Match the attributes the portal cookie was set with (see
	// setSessionCookieWithRemember) so the browser targets the same cookie.
	if h.crossSite && name == CookiePortal {
		sameSite = http.SameSiteNoneMode
		secure = true
	}
	c.SetSameSite(sameSite)
	c.SetCookie(name, "", -1, "/", h.cookieDomain, secure, true)
}

// readOrMintDeviceID returns the device id from the request cookie, minting a
// fresh opaque id when absent (which itself is the new-device signal). The
// cookie is (re)set by rememberDevice only after a fully successful login.
func (h *Handler) readOrMintDeviceID(c *gin.Context) string {
	return ReadOrMintDeviceID(c)
}

// ReadOrMintDeviceID returns the request's conditional-access device id,
// minting a fresh one when the cookie is absent. Exported because a federated
// login completes outside this package and must land in the SAME device
// history: a second cookie name, or a second id shape, would make every
// external sign-in look like an unseen device forever.
//
// Returns "" when the id cannot be generated — callers treat that as "no
// device recognition", never as a recognised device.
func ReadOrMintDeviceID(c *gin.Context) string {
	if v, err := c.Cookie(CookieDevice); err == nil && v != "" {
		return v
	}
	id, err := crypto.GenerateBase62(24)
	if err != nil {
		return ""
	}
	return id
}

// SetDeviceCookie (re)sets the long-lived device cookie. Exported alongside
// ReadOrMintDeviceID so the external-IdP path cannot drift on max-age,
// SameSite or httpOnly.
func SetDeviceCookie(c *gin.Context, deviceID, cookieDomain string, cookieSecure bool) {
	if deviceID == "" {
		return
	}
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(CookieDevice, deviceID, deviceCookieMaxAge, "/", cookieDomain, cookieSecure, true)
}

// rememberDevice records the device for the user and (re)sets the long-lived
// device cookie after a successful login. No-op when conditional access is
// unwired. Runs regardless of policy state so device history accumulates.
func (h *Handler) rememberDevice(c *gin.Context, tenantID, userID int64, deviceID string) {
	if h.ca == nil || deviceID == "" || userID == 0 {
		return
	}
	_ = h.ca.RememberDevice(c.Request.Context(), tenantID, userID, deviceID, c.Request.UserAgent())
	SetDeviceCookie(c, deviceID, h.cookieDomain, h.cookieSecure)
}

// handleAuthError maps engine errors to HTTP responses.
func (h *Handler) handleAuthError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrAuthFailed):
		response.Unauthorized(c, errcode.NumUnauthenticated, "invalid credentials")
	case errors.Is(err, ErrAccountLocked):
		// Brute-force auto-lock carries a *ratelimit.RateLimitError cause with
		// the remaining TTL — surface it as a 429 + Retry-After so SPAs can
		// show a countdown. An admin (permanent) lock has no such cause and
		// stays a plain 403.
		var rle *ratelimit.RateLimitError
		if errors.As(err, &rle) {
			c.Header("Retry-After", strconv.Itoa(int(rle.RetryAfter.Seconds())))
			response.Error(c, http.StatusTooManyRequests, errcode.NumTooManyAttempts, "too many failed attempts, temporarily locked", "")
			return
		}
		response.Error(c, http.StatusForbidden, errcode.NumAccountLocked, "account is locked", "")
	case errors.Is(err, ErrAccountDisabled):
		response.Error(c, http.StatusForbidden, errcode.NumAccountDisabled, "account is disabled", "")
	case errors.Is(err, ErrMFARequired):
		response.OK(c, map[string]any{
			"mfa_required": true,
		})
	case errors.Is(err, ErrMFAChallengeNotFound):
		response.BadRequest(c, errcode.NumInputRejected, "mfa challenge expired, please log in again")
	case errors.Is(err, ErrMFAVerifyFailed):
		response.Unauthorized(c, errcode.NumInvalidMFACode, "invalid mfa code")
	case errors.Is(err, ErrMFARateLimited):
		// Surface Retry-After so SPAs can show a countdown.
		var rle *MFARateLimitError
		if errors.As(err, &rle) {
			c.Header("Retry-After", strconv.Itoa(int(rle.RetryAfter.Seconds())))
		}
		response.Error(c, http.StatusTooManyRequests, errcode.NumTooManyAttempts, "mfa rate limited", err.Error())
	case errors.Is(err, ErrMFANotConfigured):
		response.InternalError(c, "mfa not configured", err)
	case errors.Is(err, ErrUnknownProvider):
		response.BadRequest(c, errcode.NumInvalidInput, "unsupported auth type")
	default:
		response.InternalError(c, "authentication error", err)
	}
}

// Context keys used by the auth middleware to pass values via gin.Context.
const (
	CtxUserID           = "user_id"
	CtxTenantID         = "tenant_id"
	CtxSessionID        = "session_id"
	CtxMFAEnrollPending = "mfa_enroll_pending"
	CtxPwdChangePending = "pwd_change_pending"
	// CtxNamespace is the session namespace (console/portal) the request
	// authenticated in — step-up freshness must be looked up in the SAME
	// namespace, not a hardcoded one.
	CtxNamespace = "session_namespace"
)

// GetUserID extracts the authenticated user ID from the gin context.
func GetUserID(c *gin.Context) (int64, bool) {
	v, exists := c.Get(CtxUserID)
	if !exists {
		return 0, false
	}
	id, ok := v.(int64)
	return id, ok
}

// GetTenantID extracts the tenant ID from the gin context.
func GetTenantID(c *gin.Context) (int64, bool) {
	v, exists := c.Get(CtxTenantID)
	if !exists {
		return 0, false
	}
	id, ok := v.(int64)
	return id, ok
}

// GetSessionID extracts the session ID from the gin context.
func GetSessionID(c *gin.Context) (string, bool) {
	v, exists := c.Get(CtxSessionID)
	if !exists {
		return "", false
	}
	id, ok := v.(string)
	return id, ok
}
