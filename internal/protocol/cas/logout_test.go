package cas

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/imkerbos/mxid/internal/protocol/resolver"
	"github.com/imkerbos/mxid/pkg/urlswap"
)

const (
	logoutTestIssuer  = "https://idp.example.com"
	logoutTestPortal  = "https://portal.example.com"
	logoutTestService = "https://app.example.com/cb"
)

// logoutAppResolver knows app1 only. err is what any other code returns; nil
// reproduces a resolver that reports "not found" as (nil, nil).
type logoutAppResolver struct {
	stubAppResolver
	err error
}

func (r logoutAppResolver) GetApp(_ context.Context, code string) (*resolver.AppConfig, error) {
	if code == "app1" {
		return r.app, nil
	}
	return nil, r.err
}

// logoutEnv is the CAS module built through Register, with a live protocol SSO
// session.
type logoutEnv struct {
	engine *gin.Engine
	rdb    *redis.Client
	module *Module
	sid    string
}

func newLogoutEnv(t *testing.T, issuer, portal string, lookupErr error) *logoutEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	rdb := miniredisClient(t)
	sessions := resolver.NewSessionResolver(rdb)
	sess, err := sessions.CreateSSOSession(context.Background(), 5, 1, "pwd", "192.0.2.1", "ua")
	if err != nil {
		t.Fatalf("CreateSSOSession: %v", err)
	}
	engine := gin.New()
	module := Register(engine.Group("/protocol"), issuer, portal, rdb,
		logoutAppResolver{stubAppResolver{app: casAppConfig(9, false, logoutTestService)}, lookupErr},
		stubIdentityResolver{}, sessions, nil, nil, nil, zap.NewNop())
	return &logoutEnv{engine: engine, rdb: rdb, module: module, sid: sess.ID}
}

// logout is a sign-out the user started, unless mutate says otherwise: an address
// they opened themselves needs no confirmation (see logout_confirm_test.go).
func (e *logoutEnv) logout(appCode, service string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	target := "/protocol/cas/" + appCode + "/logout"
	if service != "" {
		target += "?service=" + url.QueryEscape(service)
	}
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.AddCookie(&http.Cookie{Name: "mxid_proto_sid", Value: e.sid})
	fetchedBy("none", "navigate", "document", "")(req)
	if mutate != nil {
		mutate(req)
	}
	w := httptest.NewRecorder()
	e.engine.ServeHTTP(w, req)
	return w
}

func assertLogoutRedirect(t *testing.T, e *logoutEnv, w *httptest.ResponseRecorder, want string) {
	t.Helper()
	assertSSOSessionCleared(t, e, w)
	if w.Code != http.StatusFound || w.Header().Get("Location") != want {
		t.Fatalf("status=%d location=%q body=%s, want 302 to %q",
			w.Code, w.Header().Get("Location"), w.Body.String(), want)
	}
	if json.Valid(w.Body.Bytes()) || strings.Contains(w.Header().Get("Content-Type"), "json") {
		t.Fatalf("logout answered JSON: %s", w.Body.String())
	}
}

func assertSSOSessionCleared(t *testing.T, e *logoutEnv, w *httptest.ResponseRecorder) {
	t.Helper()
	sess, err := resolver.NewSessionResolver(e.rdb).GetProtocolSSOSession(context.Background(), e.sid)
	if err != nil || sess != nil {
		t.Fatalf("protocol SSO session survived logout: %v (err=%v)", sess, err)
	}
	for _, ck := range w.Result().Cookies() {
		if ck.Name == "mxid_proto_sid" && ck.Value == "" && ck.MaxAge < 0 {
			return
		}
	}
	t.Fatalf("protocol SSO cookie not cleared: %q", w.Header().Values("Set-Cookie"))
}

func TestCASLogout_LandsOnPortalOrAcceptedService(t *testing.T) {
	const home = logoutTestPortal + "/"
	for _, tc := range []struct {
		name, appCode, service string
		lookupErr              error
		want                   string
	}{
		{name: "accepted service", appCode: "app1", service: logoutTestService + "/bye", want: logoutTestService + "/bye"},
		{name: "no service", appCode: "app1", want: home},
		{name: "unregistered path on the app host", appCode: "app1", service: "https://app.example.com/other", want: home},
		{name: "foreign host", appCode: "app1", service: "https://evil.example/", want: home},
		{name: "protocol-relative service", appCode: "app1", service: "//evil.example/", want: home},
		{name: "unknown app", appCode: "nope", service: logoutTestService, lookupErr: errors.New("not found"), want: home},
		{name: "unknown app without an error", appCode: "nope", service: logoutTestService, want: home},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newLogoutEnv(t, logoutTestIssuer, logoutTestPortal, tc.lookupErr)
			assertLogoutRedirect(t, e, e.logout(tc.appCode, tc.service, nil), tc.want)
		})
	}
}

// The localhost portal is the case where the other redirects of this handler
// substitute the request Host; the logout landing must not.
func TestCASLogout_LandingIgnoresRequestHeaders(t *testing.T) {
	for _, portal := range []string{logoutTestPortal, "http://localhost:3501", "http://127.0.0.1:3501"} {
		t.Run(portal, func(t *testing.T) {
			e := newLogoutEnv(t, logoutTestIssuer, portal, nil)
			w := e.logout("app1", "", func(r *http.Request) {
				r.Host = "evil.example"
				r.Header.Set("X-Forwarded-Host", "evil.example")
				r.Header.Set("X-Forwarded-Proto", "http")
				r.Header.Set("Forwarded", "host=evil.example")
				r.Header.Set("Referer", "https://evil.example/")
			})
			assertLogoutRedirect(t, e, w, portal+"/")
		})
	}
}

func TestCASLogout_LandingFollowsConfiguredURLs(t *testing.T) {
	for _, tc := range []struct {
		name, issuer, portal string
		provider             urlswap.Provider
		want                 string
	}{
		{name: "trailing slash", issuer: logoutTestIssuer, portal: logoutTestPortal + "/", want: logoutTestPortal + "/"},
		{name: "runtime override wins", issuer: logoutTestIssuer, portal: logoutTestPortal,
			provider: func(context.Context) urlswap.URLs { return urlswap.URLs{Portal: "https://sso.example.org"} },
			want:     "https://sso.example.org/"},
		{name: "no portal falls back to the issuer", issuer: logoutTestIssuer, want: logoutTestIssuer + "/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newLogoutEnv(t, tc.issuer, tc.portal, nil)
			e.module.Handler.SetURLProvider(tc.provider)
			assertLogoutRedirect(t, e, e.logout("app1", "", nil), tc.want)
		})
	}
}

// With no usable base URL there is nowhere safe to send the browser: signing
// out still works, and nothing is redirected.
func TestCASLogout_UnusableBaseURLDoesNotRedirect(t *testing.T) {
	for _, portal := range []string{"", "portal.example.com", "//evil.example", "javascript:alert(1)"} {
		t.Run(portal, func(t *testing.T) {
			e := newLogoutEnv(t, "", portal, nil)
			w := e.logout("app1", "https://evil.example/", nil)
			assertSSOSessionCleared(t, e, w)
			if loc := w.Header().Get("Location"); w.Code != http.StatusOK || loc != "" {
				t.Fatalf("status=%d location=%q, want 200 without a redirect", w.Code, loc)
			}
		})
	}
}
