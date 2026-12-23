package externalidp

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/gin-gonic/gin"
	"github.com/imkerbos/mxid/pkg/authz"
	"github.com/imkerbos/mxid/pkg/ee/registry"
	"github.com/imkerbos/mxid/pkg/response"
	"github.com/imkerbos/mxid/pkg/saferedirect"
	"github.com/imkerbos/mxid/pkg/session"
	"github.com/imkerbos/mxid/pkg/tenantscope"
	"go.uber.org/zap"
)

// ConsoleGate authorizes a resolved external identity for console access.
// Returns nil to allow; a refusal should be registry.ErrConsoleNotAuthorized
// or registry.ErrConsoleBuiltinAccount so the login page can say which. It
// must reject (a) users without admin authorization and
// (b) is_builtin break-glass accounts (which are local-login only).
type ConsoleGate func(ctx context.Context, tenantID, userID int64) error

// ConsoleHandler drives external-IdP login for the admin console. It mirrors
// PortalHandler's OAuth dance but differs in three security-critical ways:
//
//   - auto-create is FORCED off: a console login only succeeds for a user who
//     already has a binding AND was provisioned through the portal/admin flow.
//   - a ConsoleGate runs after identity resolution: only admin-authorized,
//     non-built-in users get a session.
//   - it mints a console session (mxid_console_sid), not a portal/proto one.
type ConsoleHandler struct {
	svc             *Service
	resolver        IdentityResolver
	sessionMgr      *session.Manager
	gate            ConsoleGate
	tenantID        int64
	tenantByCode    TenantCodeResolver
	baseURL         string
	consoleURL      string // boot-time fallback frontend origin
	loginPath       string // path under the frontend origin, e.g. /admin/
	failurePath     string // path under the frontend origin, e.g. /admin/login?err=external
	cookieName      string
	cookieDomain    string
	cookieSecure    bool
	urlProvider     func(ctx context.Context, tenantID int64) (issuer, portal, console string)
	updateLastLogin LastLoginStamper
	recordLogin     registry.RecordLoginFunc
	assessLoginRisk registry.AssessLoginRiskFunc
	logger          *zap.Logger
}

// ConsoleHandlerOpts groups constructor parameters.
type ConsoleHandlerOpts struct {
	Svc          *Service
	Resolver     IdentityResolver
	SessionMgr   *session.Manager
	Gate         ConsoleGate
	TenantID     int64
	TenantByCode TenantCodeResolver
	BaseURL      string // backend reachable URL, used for callback URI (boot fallback)
	ConsoleURL   string // frontend console reachable URL, used for post-login redirect
	// URLProvider, when set, supplies the externally-reachable issuer/portal/
	// console URLs at request time (from settings.ExternalURLs). An empty
	// issuer falls back to BaseURL. Lets admins configure the callback URL in the
	// console instead of a boot-time env, unifying it with the protocol URLs.
	URLProvider  func(ctx context.Context, tenantID int64) (issuer, portal, console string)
	LoginURL     string // path under ConsoleURL, e.g. /admin/
	FailureURL   string // path under ConsoleURL, e.g. /admin/login?err=external
	CookieName   string
	CookieDomain string
	CookieSecure bool
	// UpdateLastLogin stamps last-login after a successful federated sign-in.
	UpdateLastLogin LastLoginStamper
	// RecordLogin appends the sign-in to the login history. An admin signing in
	// through an external directory is exactly the login an operator wants a
	// record of, so this path needs it no less than the portal one.
	RecordLogin registry.RecordLoginFunc
	// AssessLoginRisk feeds conditional access and remembers the device.
	AssessLoginRisk registry.AssessLoginRiskFunc
	// Logger records best-effort bookkeeping failures (e.g. last-login stamp).
	// nil defaults to a no-op logger.
	Logger *zap.Logger
}

func NewConsoleHandler(opts ConsoleHandlerOpts) *ConsoleHandler {
	consoleURL := opts.ConsoleURL
	if consoleURL == "" {
		consoleURL = opts.BaseURL
	}
	loginPath := opts.LoginURL
	if loginPath == "" {
		loginPath = "/admin/"
	}
	failurePath := opts.FailureURL
	if failurePath == "" {
		failurePath = "/admin/login?err=external"
	}
	logger := opts.Logger
	if logger == nil {
		logger = zap.NewNop()
	}
	return &ConsoleHandler{
		svc:             opts.Svc,
		resolver:        opts.Resolver,
		sessionMgr:      opts.SessionMgr,
		gate:            opts.Gate,
		tenantByCode:    opts.TenantByCode,
		tenantID:        opts.TenantID,
		baseURL:         opts.BaseURL,
		consoleURL:      consoleURL,
		urlProvider:     opts.URLProvider,
		loginPath:       loginPath,
		failurePath:     failurePath,
		cookieName:      opts.CookieName,
		cookieDomain:    opts.CookieDomain,
		cookieSecure:    opts.CookieSecure,
		updateLastLogin: opts.UpdateLastLogin,
		recordLogin:     opts.RecordLogin,
		assessLoginRisk: opts.AssessLoginRisk,
		logger:          logger,
	}
}

// RegisterRoutes mounts the public console external-IdP routes. The caller
// MUST NOT prefix these with auth middleware — login runs before a session
// exists.
//
//	GET /auth/external             — enabled IdP list for the console login page
//	GET /auth/external/:code/start — 302 to the provider authorize URL
//	GET /auth/external/:code/callback — exchange + admin-gated login
func (h *ConsoleHandler) RegisterRoutes(rg *gin.RouterGroup) {
	g := rg.Group("/auth/external")
	{
		g.GET("", h.list)
		g.GET("/:code/start", h.start)
		g.GET("/:code/callback", h.callback)
	}

	// These run BEFORE a session exists (login flow), so they carry no permission.
	// Declare them public to the deny-by-default gateway, else it hard-denies (403)
	// the external-login list/start/callback and Lark/OIDC login can't complete.
	// Mounted under /api/v1/console-public via register.go.
	const base = "/api/v1/console-public/auth/external"
	authz.AllowPublic(http.MethodGet, base)
	authz.AllowPublic(http.MethodGet, base+"/:code/start")
	authz.AllowPublic(http.MethodGet, base+"/:code/callback")
}

func (h *ConsoleHandler) list(c *gin.Context) {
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

// resolveReturnTo validates a user-agent-supplied return_to against the
// console origin. FAIL-CLOSED — see PortalHandler.resolveReturnTo. This is the
// public console-login route, so an unvalidated return_to is an open redirect
// fired post-authentication.
func (h *ConsoleHandler) resolveReturnTo(ctx context.Context, returnTo string) string {
	origin := h.frontendOrigin(ctx)
	if returnTo == "" {
		return origin + h.loginPath
	}
	safe, err := saferedirect.ValidateRelativeOrOrigin(returnTo, []string{origin})
	if err != nil {
		return origin + h.loginPath
	}
	if len(safe) > 0 && safe[0] == '/' {
		return origin + safe
	}
	return safe
}

// frontendOrigin returns the externally-reachable console origin — admin-
// configured (settings.ExternalURLs) at request time, falling back to the
// boot-time consoleURL. Keeps post-login/failure redirects on the real host
// instead of the env default (e.g. localhost:3500).
func (h *ConsoleHandler) frontendOrigin(ctx context.Context) string {
	if h.urlProvider != nil {
		if _, _, console := h.urlProvider(ctx, h.tenantID); console != "" {
			return originOf(console)
		}
	}
	return originOf(h.consoleURL)
}

// originOf reduces a configured frontend URL to its scheme://host origin. The
// login/failure paths (loginPath / failurePath) are absolute and already carry
// the SPA mount prefix (e.g. "/admin/login"), so the base must be the bare
// origin. Admins reasonably set console_url to the admin UI base
// "https://host/admin" (matching the field's "admin UI base" description), which
// would otherwise double up as "/admin/admin/login" and bounce the external-IdP
// callback to a non-existent route. Falls back to the raw value if it isn't an
// absolute URL.
func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return raw
	}
	return u.Scheme + "://" + u.Host
}

func (h *ConsoleHandler) loginRedirect(ctx context.Context) string {
	return h.frontendOrigin(ctx) + h.loginPath
}

func (h *ConsoleHandler) failureRedirect(ctx context.Context) string {
	return h.frontendOrigin(ctx) + h.failurePath
}

// consoleFailureSlug maps a console callback failure to a reason from a closed
// set; the login page localizes each and shows a generic sentence for anything
// else. Never the error's text: that put internal errors in the address bar and
// let a crafted link show arbitrary text on the login page.
func consoleFailureSlug(err error) string {
	switch {
	case errors.Is(err, registry.ErrConsoleNotAuthorized):
		return "console_not_authorized"
	case errors.Is(err, registry.ErrConsoleBuiltinAccount):
		return "builtin_local_only"
	default:
		return authFailureSlug(err)
	}
}

// fail logs the cause server-side and bounces to the login page with a slug.
func (h *ConsoleHandler) fail(c *gin.Context, msg string, err error) {
	h.logger.Warn(msg, zap.Error(err))
	c.Redirect(http.StatusFound, h.failureRedirect(c.Request.Context())+"&reason="+consoleFailureSlug(err))
}

func (h *ConsoleHandler) callbackURL(ctx context.Context, idpCode string) string {
	return buildRedirectURI(callbackBase(ctx, h.urlProvider, h.tenantID, h.baseURL), consoleCallbackNamespace, idpCode)
}

func (h *ConsoleHandler) start(c *gin.Context) {
	code := c.Param("code")
	finalURL := h.resolveReturnTo(c.Request.Context(), c.Query("return_to"))
	redirectURI := h.callbackURL(c.Request.Context(), code)
	started, err := h.svc.StartLogin(c.Request.Context(), h.tenantID, code, redirectURI, finalURL)
	if err != nil {
		c.Redirect(http.StatusFound, h.failureRedirect(c.Request.Context()))
		return
	}
	http.SetCookie(c.Writer, startCookie(started.State, started.BrowserSecret, redirectURI, h.cookieDomain, h.cookieSecure, int(stateTTL.Seconds())))
	c.Redirect(http.StatusFound, started.AuthorizeURL)
}

func (h *ConsoleHandler) callback(c *gin.Context) {
	state := c.Query("state")
	cbCode := c.Query("code")
	secret := takeStartSecret(c, h.callbackURL(c.Request.Context(), c.Param("code")), h.cookieDomain, h.cookieSecure)
	idp, identity, finalURL, _, err := h.svc.FinishLogin(c.Request.Context(), state, cbCode, secret)
	if err != nil {
		h.fail(c, "external console login: callback failed", err)
		return
	}

	// Pre-session OAuth callback: pin the IdP's tenant so the resolver and
	// admin gate run tenant-scoped under the gorm isolation plugin.
	c.Request = c.Request.WithContext(tenantscope.WithTenant(c.Request.Context(), idp.TenantID))

	// auto-create is forced OFF for console: an unknown identity must not
	// silently provision an admin. No binding → ErrExternalUserNotLinked.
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
		AutoCreate:   false,
		DefaultOrgID: idp.DefaultOrgID,
	})
	if err != nil {
		h.fail(c, "external console login: identity resolution failed", err)
		return
	}

	// Admin authorization + break-glass guard. Rejects non-admins and any
	// is_builtin account before a console session exists.
	if h.gate != nil {
		if gErr := h.gate(c.Request.Context(), idp.TenantID, userID); gErr != nil {
			h.fail(c, "external console login: refused by console gate", gErr)
			return
		}
	}

	sess, err := h.sessionMgr.Create(
		c.Request.Context(),
		session.NamespaceConsole,
		userID,
		idp.TenantID,
		c.ClientIP(),
		c.Request.UserAgent(),
		"external:"+identity.ProviderType,
	)
	if err != nil {
		c.Redirect(http.StatusFound, h.failureRedirect(c.Request.Context())+"&reason=session")
		return
	}
	c.SetCookie(h.cookieName, sess.ID, 86400, "/", h.cookieDomain, h.cookieSecure, true)
	// The console forces first-factor enrolment too (see mintExternalSessions).
	_ = h.sessionMgr.MarkLoginFederated(c.Request.Context(), session.NamespaceConsole, sess.ID)

	// Stamp last-login (see portal_handler.go): external logins bypass the
	// password engine, so the stamp must happen here. Best-effort but logged.
	if h.updateLastLogin != nil {
		if err := h.updateLastLogin(c.Request.Context(), userID, c.ClientIP()); err != nil {
			h.logger.Warn("external console login: update last login failed",
				zap.Int64("user_id", userID), zap.String("provider", identity.ProviderType), zap.Error(err))
		}
	}

	// Login history + conditional access, same as the portal path. An admin
	// who only ever signs in through an external directory would otherwise have
	// no history and no device baseline — the account with the most privilege
	// being the one with the least trace.
	//
	// secondFactorCleared is false: this path issues the console session without
	// an interactive challenge, so a risk signal here is one nothing mitigated.
	if h.recordLogin != nil {
		h.recordLogin(c.Request.Context(), &registry.LoginRecordInput{
			TenantID: idp.TenantID, UserID: userID, Username: identity.Username,
			AuthType: identity.ProviderType, Success: true, Stage: "login",
			IP: c.ClientIP(), UserAgent: c.Request.UserAgent(),
		})
	}
	if h.assessLoginRisk != nil {
		h.assessLoginRisk(c, idp.TenantID, userID, false)
	}

	// Record the federated admin login in the audit trail so it shows up in the
	// dashboard auth-method breakdown (bucketed by provider, e.g. "lark").
	h.svc.PublishLoginSuccess(c.Request.Context(), idp.TenantID, userID,
		identity.ProviderType, identity.Username, c.ClientIP(), c.Request.UserAgent())

	// Belt-and-suspenders: re-validate the state-carried finalURL against the
	// console origin before the post-auth redirect.
	if safe, err := saferedirect.ValidateRelativeOrOrigin(finalURL, []string{h.frontendOrigin(c.Request.Context())}); err == nil {
		finalURL = safe
	} else {
		finalURL = h.loginRedirect(c.Request.Context())
	}
	c.Redirect(http.StatusFound, finalURL)
}
