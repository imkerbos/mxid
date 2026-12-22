package externalidp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"gorm.io/datatypes"

	"github.com/imkerbos/mxid/pkg/authz"
	"github.com/imkerbos/mxid/pkg/errcode"
)

// The console shows the admin a callback address to register upstream, and the
// login flows send a redirect_uri the provider matches against it exactly. They
// were derived from different sources, so an admin on a console origin other
// than the configured one registered an address every login then failed on.
// These tests pin the shown address to the one actually sent.

// redirectRecorder is a Provider that records the redirect_uri it was asked
// to authorize with.
type redirectRecorder struct{ got *string }

func (redirectRecorder) Type() string { return "cbtest" }
func (p redirectRecorder) Authorize(_ context.Context, req *AuthorizeRequest) (*AuthorizeResponse, error) {
	*p.got = req.RedirectURI
	return &AuthorizeResponse{URL: "https://op.example.com/auth"}, nil
}
func (redirectRecorder) Exchange(context.Context, *CallbackRequest) (*ExternalIdentity, error) {
	return &ExternalIdentity{}, nil
}

const (
	cbTenant   = int64(42)
	cbCode     = "corp-sso"
	cbBootBase = "https://boot.example.com"
	cbIssuer   = "https://id.example.com/"
)

func cbService(t *testing.T, got *string) *Service {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	reg := NewRegistry()
	reg.Register("cbtest", func(*ExternalIDP) (Provider, error) { return redirectRecorder{got: got}, nil })
	idp := &ExternalIDP{ID: 1, TenantID: cbTenant, Type: "cbtest", Code: cbCode, Status: StatusEnabled, Config: datatypes.JSON("{}")}
	return &Service{repo: flowRepo{idp: idp}, rdb: rdb, registry: reg}
}

func issuerProvider(issuer string) externalURLsFunc {
	return func(context.Context, int64) (string, string, string) {
		return issuer, "https://portal.example.com", "https://console.example.com"
	}
}

// getCallbackURLs calls the admin endpoint directly and returns the status and
// decoded body.
func getCallbackURLs(t *testing.T, h *AdminHandler) (int, CallbackURLTemplates, int) {
	t.Helper()
	r := gin.New()
	r.GET("/callback-urls", h.CallbackURLs)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/callback-urls", nil))
	var body struct {
		Code int                  `json:"code"`
		Data CallbackURLTemplates `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v (%s)", err, w.Body.String())
	}
	return w.Code, body.Data, body.Code
}

// startRedirectURI runs a login start through gin and returns the
// redirect_uri the provider was handed.
func startRedirectURI(t *testing.T, handler gin.HandlerFunc, got *string) string {
	t.Helper()
	r := gin.New()
	r.GET("/start/:code", handler)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/start/"+cbCode, nil))
	if w.Code != http.StatusFound || *got == "" {
		t.Fatalf("start: status %d, redirect_uri %q (location %q)", w.Code, *got, w.Header().Get("Location"))
	}
	return *got
}

func fill(template, placeholder string) string {
	return strings.ReplaceAll(template, placeholder, cbCode)
}

func assertShownEqualsSent(t *testing.T, provider externalURLsFunc, wantBase string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	var got string
	svc := cbService(t, &got)

	status, tpl, _ := getCallbackURLs(t, NewAdminHandler(svc, cbTenant).WithCallbackBase(cbBootBase, provider))
	if status != http.StatusOK {
		t.Fatalf("callback-urls: status %d", status)
	}
	if tpl.Placeholder != CallbackCodePlaceholder {
		t.Fatalf("placeholder = %q", tpl.Placeholder)
	}

	ch := NewConsoleHandler(ConsoleHandlerOpts{
		Svc: svc, TenantID: cbTenant, BaseURL: cbBootBase, URLProvider: provider,
		ConsoleURL: "https://console.example.com",
	})
	got = ""
	consoleSent := startRedirectURI(t, ch.start, &got)

	ph := NewPortalHandler(PortalHandlerOpts{
		Svc: svc, TenantID: cbTenant, BaseURL: cbBootBase, URLProvider: provider,
		PortalURL: "https://portal.example.com",
	})
	got = ""
	portalSent := startRedirectURI(t, ph.start, &got)

	if shown := fill(tpl.Console, tpl.Placeholder); shown != consoleSent {
		t.Errorf("console: shown %q, sent %q", shown, consoleSent)
	}
	if shown := fill(tpl.Portal, tpl.Placeholder); shown != portalSent {
		t.Errorf("portal: shown %q, sent %q", shown, portalSent)
	}
	base := strings.TrimRight(wantBase, "/")
	if want := base + "/api/v1/console-public/auth/external/" + cbCode + "/callback"; consoleSent != want {
		t.Errorf("console sent %q, want %q", consoleSent, want)
	}
	if want := base + "/api/v1/portal-public/auth/external/" + cbCode + "/callback"; portalSent != want {
		t.Errorf("portal sent %q, want %q", portalSent, want)
	}
}

// The configured issuer differs from the boot base: both the shown and the
// sent address must use the issuer.
func TestCallbackURLs_MatchSentRedirectURI_ConfiguredIssuer(t *testing.T) {
	assertShownEqualsSent(t, issuerProvider(cbIssuer), cbIssuer)
}

// No issuer configured: both fall back to the boot base.
func TestCallbackURLs_MatchSentRedirectURI_BootFallback(t *testing.T) {
	assertShownEqualsSent(t, issuerProvider(""), cbBootBase)
}

// Nothing resolves: refuse with the catalogued code rather than hand out a
// relative path the admin cannot register.
func TestCallbackURLs_EmptyBaseRefused(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var got string
	svc := cbService(t, &got)
	for name, h := range map[string]*AdminHandler{
		"not wired":    NewAdminHandler(svc, cbTenant),
		"empty":        NewAdminHandler(svc, cbTenant).WithCallbackBase("", issuerProvider("")),
		"only slash":   NewAdminHandler(svc, cbTenant).WithCallbackBase("/", issuerProvider("")),
		"nil provider": NewAdminHandler(svc, cbTenant).WithCallbackBase("", nil),
	} {
		status, tpl, code := getCallbackURLs(t, h)
		if status != http.StatusInternalServerError || code != errcode.NumNotConfigured {
			t.Errorf("%s: status %d code %d, want 500 / NumNotConfigured", name, status, code)
		}
		if tpl.Console != "" || tpl.Portal != "" {
			t.Errorf("%s: returned URLs %+v", name, tpl)
		}
	}
}

// callback-urls must be declared to the deny-by-default gateway and enforce
// idp.read, mounted as initFeature does (mirrors TestTypeInfoRoutePermission).
func TestCallbackURLsRoutePermission(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const path = "/api/v1/console/external-idps/callback-urls"
	var got string
	svc := cbService(t, &got)
	az := authz.NewService(permBindings{perms: map[int64][]string{1: {"idp.read"}, 2: {"idp.update"}}}, noOrgs{})

	r := gin.New()
	console := r.Group("/api/v1/console")
	console.Use(func(c *gin.Context) {
		uid, _ := strconv.ParseInt(c.GetHeader("X-Test-User"), 10, 64)
		c.Set("user_id", uid)
		c.Set("tenant_id", cbTenant)
		c.Next()
	})
	authz.Install(console, az)
	console.Use(authz.Gateway(authz.GatewayConfig{AuditOnly: false}))
	NewAdminHandler(svc, cbTenant).WithCallbackBase(cbBootBase, issuerProvider(cbIssuer)).RegisterRoutes(console)

	// Before any request: Require self-registers at request time, which would
	// hide a missing Protect.
	if !authz.IsRegistered(http.MethodGet, path) {
		t.Fatal("callback-urls is not declared to the authz gateway")
	}
	get := func(user string) int {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Test-User", user)
		r.ServeHTTP(w, req)
		return w.Code
	}
	if code := get("1"); code != http.StatusOK {
		t.Fatalf("holder of idp.read: status %d", code)
	}
	if code := get("2"); code != http.StatusForbidden {
		t.Fatalf("user without idp.read: status %d, want 403", code)
	}
}
