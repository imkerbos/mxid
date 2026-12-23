package externalidp

import (
	"context"
	"os"

	"github.com/gin-gonic/gin"
	"github.com/imkerbos/mxid/pkg/ee/registry"
	"github.com/imkerbos/mxid/pkg/session"
)

// init registers the external-IdP framework with the startup seam; the app
// package blank-imports this package, so both editions mount its routes.
//
// It deliberately does not call registry.MarkFeature("external_idp"): the
// framework ships no connector, so /system/info must only advertise the feature
// from a binary that also registers connector types into DefaultRegistry.
func init() {
	registry.RegisterInit(initFeature)
}

// Module bundles the externalidp wiring.
type Module struct {
	Repo    Repository
	Service *Service
}

// initFeature builds the external-IdP module and mounts all three route groups
// from the seam-provided dependencies:
//   - admin CRUD on the authenticated console group (license-gated create)
//   - public portal OAuth login on /api/v1/portal-public (unauthenticated)
//   - public console OAuth login on /api/v1/console-public (unauthenticated,
//     admin-gated)
func initFeature(ic *registry.InitContext) error {
	app := ic.App
	repo := NewRepository(app.DB)
	svc := NewService(repo, app.IDGen, app.Redis, DefaultRegistry, app.EventBus, app.MasterKey)

	tenantID := app.Config.Tenant.DefaultID
	resolver := externalLoginResolver{fn: ic.ExternalLogin}

	// BaseURL: the backend's externally-reachable URL, used to build the OAuth
	// callback the provider will redirect to.
	//
	// It defaults to the SAME value the OIDC issuer resolves from, because that
	// is the browser-facing origin the deployment has already had to configure
	// and the callback must land on it. Defaulting to http://localhost:<port>
	// instead — as this did — sent providers a redirect_uri pointing at the
	// pod's own loopback, which never matches what the operator registered in
	// the provider's console: Lark rejects the authorization request with 20029
	// ("redirect URI mismatch"), pointing them at their Lark configuration
	// rather than at a default in ours. The console's runtime External URLs
	// setting still overrides this per request (see the portal handler); this is
	// the value used until one is configured.
	baseURL := envDefault("MXID_EXTERNAL_BACKEND_URL",
		app.Config.Server.ResolveBootIssuer(os.Getenv("MXID_ISSUER")))

	// Admin CRUD — authenticated console group. Given the same callback base
	// inputs as the login handlers below, so the address it shows is theirs.
	NewAdminHandler(svc, tenantID).
		WithCallbackBase(baseURL, ic.ExternalURLs).
		RegisterRoutes(app.ConsoleGroup)

	// Public portal OAuth — unauthenticated group; the visitor has no session
	// yet when they click "Login with Lark".
	portalGroup := app.Router.Group("/api/v1/portal-public")
	ph := NewPortalHandler(PortalHandlerOpts{
		Svc:          svc,
		Resolver:     resolver,
		SessionMgr:   ic.SessionMgr,
		TenantID:     tenantID,
		TenantByCode: TenantCodeResolver(ic.TenantByCode),
		BaseURL:      baseURL,
		URLProvider:  ic.ExternalURLs,
		PortalURL:    envDefault("MXID_EXTERNAL_PORTAL_URL", "http://localhost:3500"),
		LoginURL:     "/",
		FailureURL:   "/login?err=external",
		// Cookie name MUST match authn.CookiePortal — it is the portal
		// session cookie the auth middleware reads. A stable wire contract.
		CookieName:      "mxid_portal_sid",
		CookieDomain:    app.Config.Session.CookieDomain,
		CookieSecure:    app.Config.Session.CookieSecure,
		UpdateLastLogin: LastLoginStamper(ic.UpdateLastLogin),
		RecordLogin:     ic.RecordLogin,
		AssessLoginRisk: ic.AssessLoginRisk,
		// Enforce MFA on federated login when policy requires it (all / admin_only).
		MFAChallengeRequired: ic.MFAChallengeRequired,
		VerifyStepUpTOTP:     ic.VerifyStepUpTOTP,
		FederatedPasskey:     ic.FederatedPasskey,
		// Identity rebind: link a bind round-trip's result to the
		// already-authenticated caller, gated on the same sudo window as console.
		BindIdentity: ic.BindIdentity,
		StepUpFresh:  ic.StepUpFresh,
		Logger:       app.Logger,
	})

	// The callback serves two flows through one URL: an anonymous login and a
	// signed-in user's bind round-trip (see finishBind). Only the callback gets
	// the optional-session resolver — mounting it per-route instead of
	// `portalGroup.Use(...)` means the rest of this unauthenticated group (list,
	// start, mfa/verify) is unaffected by construction, sidestepping this repo's
	// past .Use-ordering incidents entirely.
	var callbackAuth gin.HandlerFunc
	if ic.OptionalSessionMiddleware != nil {
		callbackAuth = ic.OptionalSessionMiddleware(session.NamespacePortal)
	}
	ph.RegisterRoutes(portalGroup, callbackAuth)

	// Bind start route — mounted on the AUTHENTICATED portal group,
	// the opposite of portalGroup above: starting a bind requires already
	// knowing who is asking, so this route needs a session where the callback
	// above must not require one.
	securityGroup := app.PortalGroup.Group("/security")
	securityGroup.POST("/identities/bind/:idpCode", ph.startBind)

	// Public console OAuth — unauthenticated group; the ConsoleGate is the
	// security boundary (rejects non-admins + break-glass built-in accounts).
	consoleGroup := app.Router.Group("/api/v1/console-public")
	NewConsoleHandler(ConsoleHandlerOpts{
		Svc:          svc,
		Resolver:     resolver,
		SessionMgr:   ic.SessionMgr,
		Gate:         ConsoleGate(ic.ConsoleGate),
		TenantID:     tenantID,
		TenantByCode: TenantCodeResolver(ic.TenantByCode),
		BaseURL:      baseURL,
		URLProvider:  ic.ExternalURLs,
		ConsoleURL:   envDefault("MXID_EXTERNAL_CONSOLE_URL", "http://localhost:3500"),
		LoginURL:     "/admin/",
		FailureURL:   "/admin/login?err=external",
		// Cookie name MUST match authn.CookieConsole.
		CookieName:      "mxid_console_sid",
		CookieDomain:    app.Config.Session.CookieDomain,
		CookieSecure:    app.Config.Session.CookieSecure,
		UpdateLastLogin: LastLoginStamper(ic.UpdateLastLogin),
		RecordLogin:     ic.RecordLogin,
		AssessLoginRisk: ic.AssessLoginRisk,
		Logger:          app.Logger,
	}).RegisterRoutes(consoleGroup)

	return nil
}

// externalLoginResolver adapts the seam's ExternalLoginFunc to the package-local
// IdentityResolver interface the handlers expect. The two input structs are
// field-identical; this is the conversion at the seam boundary.
type externalLoginResolver struct{ fn registry.ExternalLoginFunc }

func (r externalLoginResolver) Resolve(ctx context.Context, in *ResolverInput) (int64, string, error) {
	return r.fn(ctx, &registry.ResolverInput{
		TenantID:     in.TenantID,
		ProviderType: in.ProviderType,
		ProviderID:   in.ProviderID,
		ExternalID:   in.ExternalID,
		Username:     in.Username,
		DisplayName:  in.DisplayName,
		Email:        in.Email,
		Phone:        in.Phone,
		Avatar:       in.Avatar,
		Raw:          in.Raw,
		AutoCreate:   in.AutoCreate,
		DefaultOrgID: in.DefaultOrgID,
	})
}

// envDefault returns the OS env value for key, or fallback when unset/empty.
func envDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
