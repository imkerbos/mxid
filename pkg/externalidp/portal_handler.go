package externalidp

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/imkerbos/mxid/pkg/auditctx"
	"github.com/imkerbos/mxid/pkg/ee/registry"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/metrics"
	"github.com/imkerbos/mxid/pkg/mfaerr"
	"github.com/imkerbos/mxid/pkg/response"
	"github.com/imkerbos/mxid/pkg/saferedirect"
	"github.com/imkerbos/mxid/pkg/session"
	"github.com/imkerbos/mxid/pkg/tenantscope"
	"go.uber.org/zap"
)

// IdentityResolver maps an external identity to a local user. Implemented
// by the user domain (see user.Service.ResolveExternalLogin) — defined here
// so this package does not import user/.
type IdentityResolver interface {
	Resolve(ctx context.Context, in *ResolverInput) (userID int64, username string, err error)
}

// ResolverInput mirrors user.ExternalLoginInput but kept package-local to
// avoid the cycle. Carries every field the user side needs to either link
// or auto-provision.
type ResolverInput struct {
	TenantID     int64
	ProviderType string
	ProviderID   string
	ExternalID   string
	Username     string
	DisplayName  string
	Email        string
	Phone        string
	Avatar       string
	Raw          map[string]any
	AutoCreate   bool
	DefaultOrgID *int64
}

// PortalHandler exposes the public-facing routes that drive the OAuth
// redirect dance from the portal login page.
//
// Routes registered by RegisterRoutes (mounted on the portal-public API
// group — NO auth middleware required by default):
//
//	GET  /auth/external                       — list enabled IdPs for the login page
//	GET  /auth/external/:code/start           — 302 to provider's authorize URL
//	GET  /auth/external/:code/callback        — exchange + login-or-bind + 302 to final URL
//
// startBind (POST /security/identities/bind/:idpCode) is registered
// separately by initFeature onto the AUTHENTICATED portal group — it needs a
// known caller, which is the opposite requirement of the routes above.
type PortalHandler struct {
	svc             *Service
	resolver        IdentityResolver
	sessionMgr      *session.Manager
	tenantID        int64
	tenantByCode    TenantCodeResolver
	baseURL         string // absolute backend URL used to build the IdP callback URI
	portalURL       string // absolute frontend URL prefix for post-login redirects
	loginPath       string // path under the frontend origin, e.g. /
	failurePath     string // path under the frontend origin, e.g. /login?err=external
	cookieName      string
	cookieDomain    string
	cookieSecure    bool
	urlProvider     func(ctx context.Context, tenantID int64) (issuer, portal, console string)
	updateLastLogin LastLoginStamper
	recordLogin     registry.RecordLoginFunc

	// assessLoginRisk feeds conditional access: remembers the device this
	// federated login came from and records a risky sign-in. Optional — nil
	// simply means no adaptive signals for external logins.
	assessLoginRisk registry.AssessLoginRiskFunc
	// mfaChallengeRequired reports whether this federated user must clear an
	// interactive TOTP challenge before a session is issued (MFA policy applies +
	// they hold a factor). nil disables the gate (MFA never enforced on federated
	// login — the pre-fix behaviour). No-factor users are still forced to enrol by
	// the session-creation enroll gate, independent of this.
	mfaChallengeRequired func(ctx context.Context, tenantID, userID int64) bool
	// verifyStepUpTOTP validates the challenge code, sharing the local-login
	// verifier + rate limiter. Required when mfaChallengeRequired is set.
	verifyStepUpTOTP func(ctx context.Context, userID int64, clientIP, code string) error
	// federatedPasskey lets the MFA and link steps be answered with a passkey.
	// nil = not offered: the option endpoints say so and the passkey routes
	// answer "unavailable"; the TOTP routes are unaffected.
	federatedPasskey *registry.FederatedPasskey
	// mfaChallengePath is the frontend LOGIN page route the challenge redirect
	// targets (with ?ext_mfa=<token>). It MUST be the unauthenticated login page,
	// not loginPath — loginPath ("/") is the post-login home behind the auth
	// guard, which would bounce a not-yet-authenticated challenge to /login and
	// strip the token. Defaults to "/login".
	mfaChallengePath string
	// bindIdentity attaches the external identity a bind round-trip produced to
	// an already-authenticated local user (see callback's bindUserID branch and
	// startBind). Implemented by the user domain, reached through the
	// registry seam because account-linking policy is a user-domain concern by
	// design.
	bindIdentity registry.BindIdentityFunc
	// stepUpFresh gates startBind on a fresh step-up (sudo) window. Injected
	// from the authn domain so the portal and console sudo windows never
	// diverge — this package must not invent a second freshness notion.
	stepUpFresh registry.StepUpFreshFunc
	logger      *zap.Logger
}

// TenantCodeResolver maps tenant code → id. Optional; when nil the handler
// uses the default tenantID for every request.
type TenantCodeResolver func(ctx context.Context, code string) int64

// LastLoginStamper records last_login_at / last_login_ip after a federated
// sign-in. Bridged from the user domain via the registry seam. Optional;
// nil skips the stamp (bookkeeping only, never blocks login).
type LastLoginStamper func(ctx context.Context, userID int64, ip string) error

// PortalHandlerOpts groups the constructor parameters so adding more knobs
// later (e.g. consent screen) doesn't break callers.
//
// BaseURL is the backend's externally-reachable URL — used to build the
// callback URI that Lark/Teams/... will redirect back to (e.g.
// http://localhost:10050).
//
// PortalURL is the FRONTEND's externally-reachable URL — used as the prefix
// for LoginURL/FailureURL on redirects after the callback completes (e.g.
// http://localhost:3501). When empty, defaults to BaseURL so single-port
// production deployments (where API + UI live on the same host) keep working.
type PortalHandlerOpts struct {
	Svc          *Service
	Resolver     IdentityResolver
	SessionMgr   *session.Manager
	TenantID     int64
	TenantByCode TenantCodeResolver
	BaseURL      string // backend reachable URL, used for callback URI (boot fallback)
	PortalURL    string // frontend reachable URL, used for post-login redirect
	// URLProvider, when set, supplies the externally-reachable issuer/portal/
	// console URLs at request time (from settings.ExternalURLs). An empty
	// issuer falls back to BaseURL. Lets admins configure the callback URL in the
	// console instead of a boot-time env, unifying it with the protocol URLs.
	URLProvider  func(ctx context.Context, tenantID int64) (issuer, portal, console string)
	LoginURL     string // path under PortalURL, e.g. /
	FailureURL   string // path under PortalURL, e.g. /login?err=external
	CookieName   string
	CookieDomain string
	CookieSecure bool
	// UpdateLastLogin stamps last-login after a successful federated sign-in.
	UpdateLastLogin LastLoginStamper
	// RecordLogin appends the sign-in to the login history. Nil-safe: an
	// unwired recorder means no history row, never a failed sign-in.
	RecordLogin     registry.RecordLoginFunc
	AssessLoginRisk registry.AssessLoginRiskFunc
	// MFAChallengeRequired + VerifyStepUpTOTP enforce MFA on federated login.
	// Both nil (unwired / policy off) keeps the direct-session behaviour.
	MFAChallengeRequired func(ctx context.Context, tenantID, userID int64) bool
	VerifyStepUpTOTP     func(ctx context.Context, userID int64, clientIP, code string) error
	// FederatedPasskey offers a passkey for the same MFA and identity-link
	// steps. nil = passkeys not offered there.
	FederatedPasskey *registry.FederatedPasskey
	// MFAChallengePath is the frontend login-page route the MFA challenge redirect
	// targets. Defaults to "/login".
	MFAChallengePath string
	// BindIdentity links a bind round-trip's resulting identity to the
	// already-signed-in user (portal identity-rebind route).
	BindIdentity registry.BindIdentityFunc
	// StepUpFresh gates startBind on a fresh step-up (sudo) window, shared with
	// console.
	StepUpFresh registry.StepUpFreshFunc
	// Logger records best-effort bookkeeping failures (e.g. last-login stamp).
	// nil defaults to a no-op logger.
	Logger *zap.Logger
}

func NewPortalHandler(opts PortalHandlerOpts) *PortalHandler {
	portalURL := opts.PortalURL
	if portalURL == "" {
		// In single-port deployments (prod with API + UI on same origin) the
		// frontend lives at the same hostname as the API. Fall back to BaseURL.
		portalURL = opts.BaseURL
	}
	loginPath := opts.LoginURL
	if loginPath == "" {
		loginPath = "/"
	}
	failurePath := opts.FailureURL
	if failurePath == "" {
		failurePath = "/login?err=external"
	}
	mfaChallengePath := opts.MFAChallengePath
	if mfaChallengePath == "" {
		mfaChallengePath = "/login"
	}
	logger := opts.Logger
	if logger == nil {
		logger = zap.NewNop()
	}
	return &PortalHandler{
		svc:                  opts.Svc,
		resolver:             opts.Resolver,
		sessionMgr:           opts.SessionMgr,
		tenantByCode:         opts.TenantByCode,
		tenantID:             opts.TenantID,
		baseURL:              opts.BaseURL,
		portalURL:            portalURL,
		urlProvider:          opts.URLProvider,
		loginPath:            loginPath,
		failurePath:          failurePath,
		mfaChallengePath:     mfaChallengePath,
		cookieName:           opts.CookieName,
		cookieDomain:         opts.CookieDomain,
		cookieSecure:         opts.CookieSecure,
		updateLastLogin:      opts.UpdateLastLogin,
		recordLogin:          opts.RecordLogin,
		assessLoginRisk:      opts.AssessLoginRisk,
		mfaChallengeRequired: opts.MFAChallengeRequired,
		verifyStepUpTOTP:     opts.VerifyStepUpTOTP,
		federatedPasskey:     opts.FederatedPasskey,
		bindIdentity:         opts.BindIdentity,
		stepUpFresh:          opts.StepUpFresh,
		logger:               logger,
	}
}

// RegisterRoutes attaches the public routes onto the portal group. NOTE the
// caller MUST NOT prefix this with any auth middleware — list/start/verifyMFA
// need to work for unauthenticated users.
//
// callbackAuth, when non-nil, is inserted ahead of the callback handler only
// (e.g. registry.OptionalSessionMiddlewareFunc's result). It must resolve a
// session without ever rejecting the request — the callback also completes
// anonymous logins through this exact route — which is why this is a
// per-route parameter instead of a group-wide .Use: this repo has been bitten
// before by middleware applying to routes registered before a .Use call, and
// a nil-safe parameter sidesteps that class of bug entirely. Pass nil to keep
// the callback fully public (its behaviour before identity rebind existed).
func (h *PortalHandler) RegisterRoutes(rg *gin.RouterGroup, callbackAuth gin.HandlerFunc) {
	g := rg.Group("/auth/external")
	{
		g.GET("", h.list)
		g.GET("/:code/start", h.start)
		callbackHandlers := []gin.HandlerFunc{h.callback}
		if callbackAuth != nil {
			callbackHandlers = []gin.HandlerFunc{callbackAuth, h.callback}
		}
		g.GET("/:code/callback", callbackHandlers...)
		// MFA challenge completion for federated logins gated by policy. Public
		// (no session yet) — the pending-MFA token plus the cookie of the browser
		// that started the login (browser_binding.go) are the bearer of the parked
		// login, and the TOTP verifier is rate-limited. Distinct method+path from
		// the :code routes, so per-method routing trees don't collide.
		g.POST("/mfa/verify", h.verifyMFA)
		// Passkey answers to the same parked step, keyed on the same token.
		// options says whether one is offered (only to a valid token holder).
		g.GET("/mfa/options", h.mfaOptions)
		g.POST("/mfa/webauthn/begin", h.mfaPasskeyBegin)
		g.POST("/mfa/webauthn/finish", h.mfaPasskeyFinish)
		// Identity-link completion, for an external identity that matched an
		// existing local account. Public for the same reason as the MFA pair:
		// there is no session yet, token and browser cookie are the bearer, and the
		// authorization is the TOTP code — which belongs to the matched
		// account, not to whoever holds the token.
		g.GET("/link/preview", h.linkPreview)
		g.POST("/link/verify", h.linkVerify)
		g.POST("/link/webauthn/begin", h.linkPasskeyBegin)
		g.POST("/link/webauthn/finish", h.linkPasskeyFinish)
	}
}

// list returns the publicly-visible IdP list used by the portal login page
// to render social-login buttons.
//
// Multi-tenant: ?tenant=<code> filters the list to that tenant's IdPs.
// Empty falls back to the handler's default tenant.
func (h *PortalHandler) list(c *gin.Context) {
	tenantID := h.tenantID
	if code := c.Query("tenant"); code != "" && h.tenantByCode != nil {
		if tid := h.tenantByCode(c.Request.Context(), code); tid > 0 {
			tenantID = tid
		}
	}
	c.Request = c.Request.WithContext(tenantscope.WithTenant(c.Request.Context(), tenantID))
	items, err := h.svc.ListPublic(c.Request.Context(), tenantID)
	if err != nil {
		response.InternalError(c, "list idps failed", err)
		return
	}
	response.OK(c, items)
}

// resolveReturnTo validates a user-agent-supplied return_to and resolves it
// to an absolute post-login destination. FAIL-CLOSED: this is a public,
// unauthenticated route, so an unvalidated return_to is an open redirect that
// fires after the user is authenticated. Only a same-origin relative path or
// an absolute URL on the portal origin is accepted; anything else falls back
// to the login URL and the raw attacker value is never persisted into state.
func (h *PortalHandler) resolveReturnTo(ctx context.Context, returnTo string) string {
	origin := h.frontendOrigin(ctx)
	if returnTo == "" {
		return origin + h.loginPath
	}
	safe, err := saferedirect.ValidateRelativeOrOrigin(returnTo, []string{origin})
	if err != nil {
		return origin + h.loginPath
	}
	// A validated relative path resolves against the frontend host so the
	// callback redirect lands on the portal, not the backend API host.
	if len(safe) > 0 && safe[0] == '/' {
		return origin + safe
	}
	return safe
}

// frontendOrigin returns the externally-reachable portal origin — admin-
// configured (settings.ExternalURLs) at request time, falling back to the
// boot-time portalURL. Keeps post-login/failure redirects on the real host
// instead of the env default (e.g. localhost:3500).
func (h *PortalHandler) frontendOrigin(ctx context.Context) string {
	if h.urlProvider != nil {
		if _, portal, _ := h.urlProvider(ctx, h.tenantID); portal != "" {
			return originOf(portal)
		}
	}
	return originOf(h.portalURL)
}

func (h *PortalHandler) loginRedirect(ctx context.Context) string {
	return h.frontendOrigin(ctx) + h.loginPath
}

func (h *PortalHandler) failureRedirect(ctx context.Context) string {
	return h.frontendOrigin(ctx) + h.failurePath
}

// extPendingCookie marks "a federated login left this browser and has not come
// back". The login page reads it to explain a dead end we cannot otherwise see:
// when the IdP's own login page fails (Lark returned a bare 502 from its
// accounts host), the browser never returns here, so no callback runs, no error
// is recorded, and the user is left staring at someone else's error page. On the
// way back — success or failure — the cookie is cleared, so a leftover is
// exactly the "never came back" case.
//
// Lifetime matches the OAuth state TTL: past that the round-trip cannot be
// completed anyway.
const extPendingCookie = "mxid_ext_pending"

func (h *PortalHandler) setExtPending(c *gin.Context, idpCode string) {
	// Not HttpOnly: the login page is the only reader and it is same-origin
	// JavaScript. Nothing secret is in it — just which provider was tried.
	c.SetCookie(extPendingCookie, idpCode, int(stateTTL.Seconds()), "/", h.cookieDomain, h.cookieSecure, false)
}

func (h *PortalHandler) clearExtPending(c *gin.Context) {
	c.SetCookie(extPendingCookie, "", -1, "/", h.cookieDomain, h.cookieSecure, false)
}

// authFailureSlugGeneric is the fallback reason for any callback-path failure
// that isn't one of the known identity-rebind conflicts below — a decode
// error, an expired OAuth state, a provider exchange failure, a database
// error, anything. The frontend shows one generic sentence for all of them;
// it cannot do anything more specific with an opaque failure anyway, and
// showing it more of the message would mean showing it the message.
const authFailureSlugGeneric = "external_auth_failed"

// authFailureSlug maps a callback-path error to a STABLE, URL-safe slug —
// never the error's own text. err.Error() reaching a redirect's query string
// once put unfiltered database-error fragments into the browser's address
// bar, its history, and server access logs; this is the fix; do not
// reintroduce url.QueryEscape(err.Error()) at any of this function's call
// sites (see failure_slug_test.go, which fails if that regresses).
//
// The three named conflicts are the user domain's identity-rebind
// sentinels, translated to registry.Err* by app/adapters_user.go's
// translateSeamErr (this package does not import the internal user domain to
// compare against the originals directly). Everything else — OAuth state
// errors, provider exchange failures, wrapped database errors — collapses to
// the one generic slug; the caller is responsible for logging the real err
// server-side before calling this, so the cause is not lost, only kept out of
// the URL.
func authFailureSlug(err error) string {
	switch {
	case errors.Is(err, registry.ErrExternalIDTaken):
		return "external_id_taken"
	case errors.Is(err, registry.ErrIdentityAlreadyBound):
		return "identity_already_bound"
	case errors.Is(err, registry.ErrExternalUserDeleted):
		return "external_user_deleted"
	case errors.Is(err, registry.ErrExternalLinkAmbiguous):
		// Addressed to someone who cannot fix it themselves: two accounts share
		// this identity's address, or the matched one already signs in through
		// this provider. Either way an administrator has to settle it, so the
		// slug must not read as a retryable sign-in failure.
		return "link_ambiguous"
	default:
		return authFailureSlugGeneric
	}
}

// callbackURL builds the OAuth redirect_uri for idpCode on callbackBase.
// Shared by start (login) and startBind (identity rebind) so a bind
// round-trip always targets the SAME callback URL a login does — the
// alternative, a dedicated bind callback, would need every deployed tenant to
// add a second redirect_uri to their IdP console.
func (h *PortalHandler) callbackURL(ctx context.Context, idpCode string) string {
	return buildRedirectURI(callbackBase(ctx, h.urlProvider, h.tenantID, h.baseURL), portalCallbackNamespace, idpCode)
}

func (h *PortalHandler) setStartCookie(c *gin.Context, s *StartedLogin, redirectURI string) {
	http.SetCookie(c.Writer, startCookie(s.State, s.BrowserSecret, redirectURI, h.cookieDomain, h.cookieSecure, int(stateTTL.Seconds())))
}

func (h *PortalHandler) start(c *gin.Context) {
	code := c.Param("code")
	finalURL := h.resolveReturnTo(c.Request.Context(), c.Query("return_to"))
	redirectURI := h.callbackURL(c.Request.Context(), code)
	started, err := h.svc.StartLogin(c.Request.Context(), h.tenantID, code, redirectURI, finalURL)
	if err != nil {
		c.Redirect(http.StatusFound, h.failureRedirect(c.Request.Context()))
		return
	}
	h.setStartCookie(c, started, redirectURI)
	h.setExtPending(c, code)
	metrics.ExternalLoginPhase(code, "start")
	c.Redirect(http.StatusFound, started.AuthorizeURL)
}

// startBind kicks off the same authorization round-trip as start, except the
// result attaches the external account to the CALLER's own profile instead of
// signing someone in. Mounted on the authenticated portal group (initFeature)
// — the whole point of a bind is that we already know who is asking, so the
// user id is taken from the live session and never from the request body or
// query string (see the callback's bindUserID branch for the other half of
// that guarantee).
func (h *PortalHandler) startBind(c *gin.Context) {
	actor, ok := auditctx.From(c.Request.Context())
	if !ok || actor.ActorID == 0 {
		response.Unauthorized(c, errcode.NumUnauthenticated, "sign in required")
		return
	}
	if h.stepUpFresh == nil || !h.stepUpFresh(c, actor.TenantID) {
		response.Forbidden(c, errcode.NumStepUpRequiredNum, "recent MFA required to bind an external account")
		return
	}
	if h.bindIdentity == nil {
		response.InternalError(c, "identity binding not configured")
		return
	}

	idpCode := c.Param("idpCode")
	redirectURI := h.callbackURL(c.Request.Context(), idpCode)
	finalURL := h.frontendOrigin(c.Request.Context()) + "/security"
	started, err := h.svc.StartBind(c.Request.Context(), actor.TenantID, idpCode, redirectURI, finalURL, actor.ActorID)
	if err != nil {
		response.InternalError(c, "start bind failed", err)
		return
	}
	// A POST answered with a redirect URL, not a 302: the browser must not
	// auto-follow a cross-origin redirect from an XHR/fetch call. The SPA reads
	// authorize_url and navigates itself.
	h.setStartCookie(c, started, redirectURI)
	response.OK(c, gin.H{"authorize_url": started.AuthorizeURL})
}

// finishBind completes a bind round-trip (callback's bindUserID > 0 branch):
// attach the freshly-authenticated external identity to bindUserID instead of
// minting a session.
//
// Security-critical checks, in order:
//  1. bindUserID is whatever FinishLogin read back from the Redis state entry
//     StartBind wrote — the caller of this function never re-derives it from
//     the query string (see stateEntry.BindUserID's doc comment).
//  2. It must equal the CALLING session's user, resolved by
//     OptionalAuthMiddleware (register.go wires it onto this route only).
//     Without this check, an attacker could start a bind for their own
//     account, send the resulting callback URL to a victim, and have the
//     attacker's external identity attach to whoever's session opens it —
//     the victim's, since they are the one clicking. Refuses instead of
//     proceeding on any mismatch, including "no session at all" (a bind
//     round-trip's callback landing with a logged-out browser is already an
//     anomaly, not a case to guess through).
func (h *PortalHandler) finishBind(c *gin.Context, idp *ExternalIDP, identity *ExternalIdentity, finalURL string, bindUserID int64) {
	actor, ok := auditctx.From(c.Request.Context())
	if !ok || actor.ActorID == 0 || actor.ActorID != bindUserID {
		h.logger.Warn("external identity bind: session mismatch at callback",
			zap.Int64("state_bind_user_id", bindUserID), zap.Bool("has_session", ok))
		c.Redirect(http.StatusFound, h.failureRedirect(c.Request.Context())+"&reason=bind_session_mismatch")
		return
	}
	if h.bindIdentity == nil {
		c.Redirect(http.StatusFound, h.failureRedirect(c.Request.Context())+"&reason=bind_unconfigured")
		return
	}
	if err := h.bindIdentity(c.Request.Context(), &registry.BindIdentityInput{
		TenantID:     idp.TenantID,
		UserID:       bindUserID,
		ProviderType: identity.ProviderType,
		ProviderID:   identity.ProviderID,
		ExternalID:   identity.ExternalID,
		DisplayName:  identity.DisplayName,
		Raw:          identity.Raw,
	}); err != nil {
		// Logged here, not put in the redirect: the caller only ever sees the
		// stable slug (authFailureSlug), never this error's own text — see its
		// doc comment for why.
		h.logger.Warn("external identity bind failed", zap.Int64("user_id", bindUserID), zap.Error(err))
		c.Redirect(http.StatusFound, h.failureRedirect(c.Request.Context())+"&reason="+authFailureSlug(err))
		return
	}
	c.Redirect(http.StatusFound, finalURL+"?bind=ok")
}

// startIdentityLink parks the freshly-authenticated external identity against
// the local account it matched and bounces the browser to the portal's link
// page. No binding is written here: holding this token only means an IdP
// asserted a matching email, and an email is something the IdP's own users may
// be able to choose. The TOTP check in linkVerify is the part an attacker
// cannot satisfy, so it — not this function — is the authorization.
func (h *PortalHandler) startIdentityLink(c *gin.Context, idp *ExternalIDP, identity *ExternalIdentity, finalURL string, link *registry.ExternalLinkRequired) {
	if h.verifyStepUpTOTP == nil {
		// Without a verifier there is no way to prove ownership, and falling
		// back to "link anyway" would be the vulnerability this whole flow
		// exists to avoid. Refuse instead.
		h.logger.Error("external identity link: no totp verifier configured")
		c.Redirect(http.StatusFound, h.failureRedirect(c.Request.Context())+"&reason=link_unconfigured")
		return
	}
	secret, secretHash := newBrowserSecret()
	token, err := h.svc.StorePendingLink(c.Request.Context(), PendingLink{
		CandidateUserID: link.UserID,
		TenantID:        idp.TenantID,
		ProviderType:    identity.ProviderType,
		ProviderID:      identity.ProviderID,
		ExternalID:      identity.ExternalID,
		DisplayName:     identity.DisplayName,
		Username:        link.Username,
		Email:           link.Email,
		Raw:             identity.Raw,
		FinalURL:        finalURL,
		ClientIP:        c.ClientIP(),
		UserAgent:       c.Request.UserAgent(),
		BrowserHash:     secretHash,
	})
	if err != nil {
		h.logger.Error("external identity link: park pending link failed", zap.Error(err))
		c.Redirect(http.StatusFound, h.failureRedirect(c.Request.Context())+"&reason=link_state")
		return
	}
	h.setPendingCookie(c, pendingLinkCookie, secret, pendingLinkTTL)
	// Same reasoning as the MFA bounce: the login PAGE, not loginPath, because
	// the latter sits behind the auth guard and would strip the query.
	//
	// The token travels in the URL, so it alone must not be enough: whoever is
	// sent that link would answer for an identity that is not theirs. The
	// cookie above ties it to this browser, which started the login. The identifiers do NOT. Even masked, a
	// username in a redirect lands in browser history and access logs, and the
	// page can fetch the masked hint over XHR instead.
	challenge := h.frontendOrigin(c.Request.Context()) + h.mfaChallengePath
	sep := "?"
	if strings.Contains(challenge, "?") {
		sep = "&"
	}
	c.Redirect(http.StatusFound, challenge+sep+"ext_link="+url.QueryEscape(token))
}

// linkPreview renders the parked link as masked hints so the page can say
// which account it is about.
//
// Masked, and identical in shape whether or not the token resolves, because an
// unmasked answer here would make this endpoint a membership oracle: anyone
// holding a token could read back a full address, and a differently-shaped
// "not found" would confirm which tokens were real.
func (h *PortalHandler) linkPreview(c *gin.Context) {
	p, err := h.peekLink(c, c.Query("token"))
	if err != nil {
		response.BadRequest(c, errcode.NumInputRejected, "link session expired, restart login")
		return
	}
	// The username is what the match was made on, so it is what the person
	// needs to recognise. The email goes along for recognition only — the two
	// directories may sit on different mail domains, so it can look unfamiliar
	// and must not be the thing being confirmed.
	response.OK(c, gin.H{
		"username": maskIdentifier(p.Username),
		"email":    maskEmail(p.Email),
		"provider": p.ProviderType,
		// Whether this surface takes passkeys at all. Never whether the matched
		// account holds one: that would be news to someone who has proved
		// nothing yet (see registry.FederatedPasskey.LinkOffered).
		"passkey": h.passkeySupported() &&
			h.federatedPasskey.LinkOffered(tenantscope.WithTenant(c.Request.Context(), p.TenantID)),
	})
}

// linkVerify completes an identity link: it checks a TOTP code belonging to the
// PARKED candidate account, and only then writes the binding and issues a
// session.
//
// The account id comes from the parked entry, never from the request. A
// client-supplied id here would let anyone who reached the park step bind their
// external identity onto any account they could name.
func (h *PortalHandler) linkVerify(c *gin.Context) {
	var req struct {
		Token string `json:"token" binding:"required"`
		Code  string `json:"code" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}
	if h.verifyStepUpTOTP == nil || h.bindIdentity == nil {
		response.InternalError(c, "external identity link not configured")
		return
	}
	p, err := h.peekLink(c, req.Token)
	if err != nil {
		response.BadRequest(c, errcode.NumInputRejected, "link session expired, restart login")
		return
	}
	// Public route (no session yet): pin the parked tenant so the TOTP verify
	// and the binding write run tenant-scoped.
	ctx := tenantscope.WithTenant(c.Request.Context(), p.TenantID)
	c.Request = c.Request.WithContext(ctx)

	if err := h.verifyStepUpTOTP(ctx, p.CandidateUserID, c.ClientIP(), req.Code); err != nil {
		// A candidate with no enrolled factor cannot prove ownership at all,
		// and that is NOT the wiring fault respondMFAError reads
		// ErrNotConfigured as: on the MFA-challenge path a user without a
		// factor is never parked, so there the sentinel really does mean
		// "verifier missing". Here it means "this account has nothing to prove
		// with" — a dead end the person cannot act on, since enrolling needs a
		// session and a session is what they were trying to get. Answer with
		// the advice (ask an administrator) instead of a 500.
		if errors.Is(err, mfaerr.ErrNotConfigured) {
			h.logger.Warn("external identity link: candidate holds no mfa factor",
				zap.Int64("user_id", p.CandidateUserID))
			response.Error(c, http.StatusForbidden, errcode.NumLinkNeedsMFAFactor,
				"this account cannot be linked at sign-in", "")
			return
		}
		// Peek kept the token so a mistyped code can be retried inside the
		// TTL; verifyStepUpTOTP is rate-limited per user+IP. Error mapping is
		// shared with the federated-MFA path so the SPA branches on one set of
		// codes.
		h.respondMFAError(c, err)
		return
	}

	h.completeLink(c, req.Token, p)
}

// completeLink writes the binding and issues the session once the parked
// candidate's ownership is proved (TOTP / backup code, or a passkey).
//
// The token is spent first and decides the winner: a second proof that verified
// at the same moment binds and mints nothing.
func (h *PortalHandler) completeLink(c *gin.Context, token string, p *PendingLink) {
	ctx := c.Request.Context()
	won, err := h.svc.ConsumePendingLink(ctx, token)
	if err != nil {
		response.InternalError(c, "external identity link failed", err)
		return
	}
	if !won {
		response.BadRequest(c, errcode.NumInputRejected, "link session expired, restart login")
		return
	}
	h.clearPendingCookie(c, pendingLinkCookie)
	if err := h.bindIdentity(ctx, &registry.BindIdentityInput{
		TenantID:     p.TenantID,
		UserID:       p.CandidateUserID,
		ProviderType: p.ProviderType,
		ProviderID:   p.ProviderID,
		ExternalID:   p.ExternalID,
		DisplayName:  p.DisplayName,
		Raw:          p.Raw,
		// Audited distinctly from a portal self-service bind: the caller here
		// held no session, and what authorized the write was a second factor.
		LinkedAtLogin: true,
	}); err != nil {
		// A conflict that appeared between the park and the proof — someone
		// else bound this external id in the meantime, say. The token is already
		// spent, so the person signs in again; the message says why.
		h.logger.Warn("external identity link: bind failed",
			zap.Int64("user_id", p.CandidateUserID), zap.Error(err))
		response.BadRequest(c, errcode.NumInputRejected, "could not link this identity")
		return
	}
	response.OK(c, gin.H{
		"redirect": h.mintExternalSessions(c, p.CandidateUserID, p.TenantID, p.ProviderType, p.Username, p.FinalURL, true),
	})
}

// maskEmail renders an address as a hint rather than a value: enough for its
// owner to recognise, not enough to learn one that was not already known.
func maskEmail(s string) string {
	at := strings.LastIndex(s, "@")
	if at <= 0 {
		return maskIdentifier(s)
	}
	return maskIdentifier(s[:at]) + "@" + maskIdentifier(s[at+1:])
}

// maskIdentifier keeps the first and last rune and replaces the middle. Short
// values are replaced wholesale — keeping both ends of a three-character name
// would leak most of it.
func maskIdentifier(s string) string {
	r := []rune(s)
	switch {
	case len(r) == 0:
		return ""
	case len(r) <= 3:
		return strings.Repeat("*", len(r))
	default:
		return string(r[0]) + strings.Repeat("*", len(r)-2) + string(r[len(r)-1])
	}
}

func (h *PortalHandler) callback(c *gin.Context) {
	// Reaching here at all means the browser came back, whatever the outcome —
	// so the "left and never returned" marker is done, on every exit path below.
	h.clearExtPending(c)
	// Provider unknown until the state resolves; label by the code in the path,
	// which is what start() counted too, so the pair lines up.
	metrics.ExternalLoginPhase(c.Param("code"), "callback")

	state := c.Query("state")
	cbCode := c.Query("code")
	secret := takeStartSecret(c, h.callbackURL(c.Request.Context(), c.Param("code")), h.cookieDomain, h.cookieSecure)
	idp, identity, finalURL, bindUserID, err := h.svc.FinishLogin(c.Request.Context(), state, cbCode, secret)
	if err != nil {
		h.logger.Warn("external idp callback: finish login failed", zap.Error(err))
		c.Redirect(http.StatusFound, h.failureRedirect(c.Request.Context())+"&reason="+authFailureSlug(err))
		return
	}

	// Pre-session OAuth callback: pin the IdP's tenant so the resolver's /
	// bindIdentity's user/identity reads + writes run tenant-scoped.
	c.Request = c.Request.WithContext(tenantscope.WithTenant(c.Request.Context(), idp.TenantID))

	if bindUserID > 0 {
		h.finishBind(c, idp, identity, finalURL, bindUserID)
		return
	}

	userID, _, err := h.resolver.Resolve(c.Request.Context(), &ResolverInput{
		TenantID:     idp.TenantID,
		ProviderType: identity.ProviderType,
		ProviderID:   identity.ProviderID,
		ExternalID:   identity.ExternalID,
		Username:     identity.Username,
		DisplayName:  identity.DisplayName,
		Email:        identity.Email,
		Phone:        identity.Phone,
		Avatar:       identity.Avatar,
		Raw:          identity.Raw,
		AutoCreate:   idp.AutoCreate,
		DefaultOrgID: idp.DefaultOrgID,
	})
	if err != nil {
		// Not every non-nil answer here is a failure. A match against an
		// existing local account is the provider-migration case: this person
		// already has an account, created by the IdP they are moving off.
		// Auto-creating a second one would leave them staring at an empty
		// profile while their roles, groups and app access sit on the account
		// they can no longer reach.
		var link *registry.ExternalLinkRequired
		if errors.As(err, &link) {
			h.startIdentityLink(c, idp, identity, finalURL, link)
			return
		}
		h.logger.Warn("external idp callback: resolve login failed", zap.Error(err))
		c.Redirect(http.StatusFound, h.failureRedirect(c.Request.Context())+"&reason="+authFailureSlug(err))
		return
	}

	// MFA policy may demand an interactive second factor before a session is
	// issued — a federated first factor alone isn't enough under "force MFA".
	// Park the login and bounce to the portal MFA challenge page; the verify
	// endpoint finishes it. NOTE: no-factor users are NOT parked here — they get
	// a session and the enroll gate (SetEnrollDecider at session Create) forces
	// enrolment on the next request, covering every login method uniformly.
	if h.mfaChallengeRequired != nil && h.mfaChallengeRequired(c.Request.Context(), idp.TenantID, userID) {
		secret, secretHash := newBrowserSecret()
		token, perr := h.svc.StorePendingMFA(c.Request.Context(), PendingMFA{
			UserID:      userID,
			TenantID:    idp.TenantID,
			Provider:    identity.ProviderType,
			Username:    identity.Username,
			FinalURL:    finalURL,
			ClientIP:    c.ClientIP(),
			UserAgent:   c.Request.UserAgent(),
			BrowserHash: secretHash,
		})
		if perr != nil {
			h.logger.Error("external portal login: park pending mfa failed", zap.Error(perr))
			c.Redirect(http.StatusFound, h.failureRedirect(c.Request.Context())+"&reason=mfa_state")
			return
		}
		h.setPendingCookie(c, pendingMFACookie, secret, pendingMFATTL)
		// Bounce to the unauthenticated login PAGE (not loginPath "/", which sits
		// behind the auth guard and would strip the query on the redirect to
		// /login). The FE reads ?ext_mfa=<token>, collects a TOTP code, and POSTs
		// it to /auth/external/mfa/verify.
		challenge := h.frontendOrigin(c.Request.Context()) + h.mfaChallengePath
		sep := "?"
		if strings.Contains(challenge, "?") {
			sep = "&"
		}
		c.Redirect(http.StatusFound, challenge+sep+"ext_mfa="+url.QueryEscape(token))
		return
	}

	// No MFA challenge required → issue the session directly.
	c.Redirect(http.StatusFound, h.mintExternalSessions(
		c, userID, idp.TenantID, identity.ProviderType, identity.Username, finalURL, false))
}

// mintExternalSessions finishes a federated login: issues the portal + proto
// sessions, stamps last-login, publishes the audit event, and returns the
// validated post-login destination. mfaVerified=true also marks the portal
// session step-up fresh (the user just cleared a TOTP challenge), so a form-fill
// reveal / high-risk op right afterwards falls inside the sudo window.
//
// Shared by the direct callback path (302) and the MFA-verify endpoint (JSON).
func (h *PortalHandler) mintExternalSessions(c *gin.Context, userID, tenantID int64, providerType, username, finalURL string, mfaVerified bool) string {
	sess, err := h.sessionMgr.Create(
		c.Request.Context(), session.NamespacePortal, userID, tenantID,
		c.ClientIP(), c.Request.UserAgent(), "external:"+providerType,
	)
	if err != nil {
		return h.failureRedirect(c.Request.Context()) + "&reason=session"
	}
	c.SetCookie(h.cookieName, sess.ID, 86400, "/", h.cookieDomain, h.cookieSecure, true)

	// Stamp step-up freshness on a just-passed challenge so federated users match
	// the local-login flow (which stamps on MFA verify). Without this an external
	// user could never satisfy a step-up (form-fill reveal, high-risk deletes).
	//
	// Without a challenge nothing but the login itself was proved, which is worth
	// one thing: enrolling the first factor when policy demands one.
	if mfaVerified {
		_ = h.sessionMgr.MarkMFAVerified(c.Request.Context(), session.NamespacePortal, sess.ID)
	} else {
		_ = h.sessionMgr.MarkLoginFederated(c.Request.Context(), session.NamespacePortal, sess.ID)
	}

	// Stamp last-login. External logins bypass the password engine (the only
	// other UpdateLastLogin caller), so without this the user's "last login"
	// never reflects a federated sign-in. Best-effort — a bookkeeping failure
	// must not fail an otherwise successful login, but is logged (not silently
	// swallowed) so a persistent DB problem is diagnosable.
	if h.updateLastLogin != nil {
		if err := h.updateLastLogin(c.Request.Context(), userID, c.ClientIP()); err != nil {
			h.logger.Warn("external portal login: update last login failed",
				zap.Int64("user_id", userID), zap.String("provider", providerType), zap.Error(err))
		}
	}

	// Append to the login history. The password engine records its own
	// attempts and this path never reaches it, so without this a user who only
	// ever signs in through an external IdP shows an empty history — and
	// conditional access reads the same table to decide whether a sign-in
	// comes from a new country, an impossible journey or an unseen device, so
	// the hole is a missing baseline, not just a missing screen.
	//
	// Logged as the provider ("lark", "teams") rather than a generic
	// "external": the local path writes "local" here, and an operator reading
	// the history has to be able to tell which directory was used.
	if h.recordLogin != nil {
		h.recordLogin(c.Request.Context(), &registry.LoginRecordInput{
			TenantID: tenantID, UserID: userID, Username: username,
			AuthType: providerType, Success: true, Stage: "login",
			IP: c.ClientIP(), UserAgent: c.Request.UserAgent(),
		})
	}

	// Conditional access: remember the device and assess the sign-in's risk.
	// Without this an external-only user has no device history at all, so every
	// one of their sign-ins reads as an unseen device, and a risky one leaves no
	// record. mfaVerified says whether this login already cleared an
	// interactive challenge, which is what decides how a risk signal is handled.
	if h.assessLoginRisk != nil {
		h.assessLoginRisk(c, tenantID, userID, mfaVerified)
	}

	// Record the federated login in the audit trail so it shows up in the
	// dashboard auth-method breakdown (bucketed by provider, e.g. "lark").
	// Local logins publish this from the authn engine; external logins bypass
	// that engine, so publish here explicitly.
	h.svc.PublishLoginSuccess(c.Request.Context(), tenantID, userID,
		providerType, username, c.ClientIP(), c.Request.UserAgent())

	// Also mint a proto-scope session so SSO continues to work without
	// re-prompting at /protocol/oidc/authorize.
	if protoSess, err := h.sessionMgr.Create(
		c.Request.Context(), session.NamespaceProtocol, userID, tenantID,
		c.ClientIP(), c.Request.UserAgent(), "external:"+providerType,
	); err == nil {
		c.SetCookie("mxid_proto_sid", protoSess.ID, 24*60*60, "/", h.cookieDomain, h.cookieSecure, true)
	}

	// Belt-and-suspenders: finalURL was validated + absolutised at start() before
	// being persisted into Redis state, but re-validate against the portal origin
	// here so a tampered/legacy state value can never become an open redirect.
	if safe, err := saferedirect.ValidateRelativeOrOrigin(finalURL, []string{h.frontendOrigin(c.Request.Context())}); err == nil {
		return safe
	}
	return h.loginRedirect(c.Request.Context())
}

// verifyMFA completes a federated login that MFA policy parked pending a TOTP
// challenge. The portal login page calls it (XHR) with the ext_mfa token + code.
// On success it sets the session cookies and returns the post-login redirect URL.
func (h *PortalHandler) verifyMFA(c *gin.Context) {
	var req struct {
		Token string `json:"token" binding:"required"`
		Code  string `json:"code" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}
	if h.verifyStepUpTOTP == nil {
		response.InternalError(c, "external mfa verify not configured")
		return
	}
	p, err := h.peekMFA(c, req.Token)
	if err != nil {
		response.BadRequest(c, errcode.NumInputRejected, "mfa session expired, restart login")
		return
	}
	// Public route (no session yet) — pin the parked tenant so the TOTP verify and
	// the downstream session/last-login writes run tenant-scoped.
	ctx := tenantscope.WithTenant(c.Request.Context(), p.TenantID)
	c.Request = c.Request.WithContext(ctx)
	if err := h.verifyStepUpTOTP(ctx, p.UserID, c.ClientIP(), req.Code); err != nil {
		// Peek (not consume) kept the token, so the user can retry within the TTL;
		// verifyStepUpTOTP is rate-limited per user+IP against brute force.
		//
		// Each failure mode gets its own answer. Flattening them into "invalid
		// mfa code" told a rate-limited user their code was wrong on every
		// attempt of a fifteen-minute lockout — so they kept typing codes that
		// could not possibly be accepted. The codes match the local-login path
		// (authn.Handler) because the SPA branches on the number, not the
		// sentence.
		h.respondMFAError(c, err)
		return
	}
	h.completeMFA(c, req.Token, p)
}

// completeMFA finishes a parked federated login once its second factor
// verified: one proof, one session. The token is spent first and decides the
// winner when two proofs verified at the same moment.
func (h *PortalHandler) completeMFA(c *gin.Context, token string, p *PendingMFA) {
	won, err := h.svc.ConsumePendingMFA(c.Request.Context(), token)
	if err != nil {
		response.InternalError(c, "external mfa verify failed", err)
		return
	}
	if !won {
		response.BadRequest(c, errcode.NumInputRejected, "mfa session expired, restart login")
		return
	}
	h.clearPendingCookie(c, pendingMFACookie)
	response.OK(c, gin.H{
		"redirect": h.mintExternalSessions(c, p.UserID, p.TenantID, p.Provider, p.Username, p.FinalURL, true),
	})
}

// respondMFAError renders a failed federated TOTP verify, mirroring the
// local-login mapping in the authn handler. The sentinels come from
// pkg/mfaerr rather than internal/domain/authn so this package stays decoupled
// from the authn domain.
func (h *PortalHandler) respondMFAError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, mfaerr.ErrRateLimited):
		// Retry-After lets the portal count down instead of inviting a retry
		// that is guaranteed to fail. The error's own message carries the
		// remaining time; it is safe to show — the account is already known to
		// the person holding a verified first factor.
		if d, ok := retryAfter(err); ok {
			c.Header("Retry-After", strconv.Itoa(int(d.Seconds())))
		}
		response.Error(c, http.StatusTooManyRequests, errcode.NumTooManyAttempts,
			"too many failed attempts, temporarily locked", "")
	case errors.Is(err, mfaerr.ErrCodeReused):
		// The digits were right, the 30-second step was already spent. Saying
		// "wrong code" sends the user back to re-read the same digits.
		//
		// NumTOTPCodeReused is a *localized* code: the SPA replaces this
		// sentence with errors.totpCodeReused. The same code the local step-up
		// and the portal security handler already use — reusing a generic code
		// here would have left this one message in English.
		response.BadRequest(c, errcode.NumTOTPCodeReused, "totp code already used, wait for the next one")
	case errors.Is(err, mfaerr.ErrPasskeyUnavailable):
		response.Forbidden(c, errcode.NumPasskeyUnavailable, "passkeys are not available here")
	case errors.Is(err, mfaerr.ErrNotConfigured):
		// A wiring fault, not the user's mistake.
		h.logger.Error("external portal mfa verify: verifier not configured", zap.Error(err))
		response.InternalError(c, "mfa not configured")
	default:
		// NumInvalidMFACode (a 401xx code) over HTTP 400, deliberately. The
		// local-login path answers 401 here, but this route is pre-session and
		// the SPA's global interceptor turns ANY 401 into a
		// `mxid:unauthorized` event, which navigates to a bare /login —
		// dropping the ?ext_mfa= token and reporting "session expired". That
		// would strand the parked federated login on a mistyped digit. The
		// status stays 400; the business code is what the SPA localizes.
		response.BadRequest(c, errcode.NumInvalidMFACode, "invalid mfa code")
	}
}

// retryAfter digs the remaining lock duration out of the rate-limit error. The
// concrete type lives in an internal package, so match on the interface it
// satisfies rather than the type.
func retryAfter(err error) (time.Duration, bool) {
	var ra mfaerr.RetryAfterer
	if errors.As(err, &ra) {
		return ra.RetryAfterDuration(), true
	}
	return 0, false
}
