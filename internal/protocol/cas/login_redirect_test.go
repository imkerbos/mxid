package cas

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gin-gonic/gin"
)

// loginBounce returns the query the portal login page receives.
func loginBounce(t *testing.T, appCode, service string) url.Values {
	t.Helper()
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	(&Handler{issuer: logoutTestIssuer, portalURL: logoutTestPortal}).redirectToLogin(c, appCode, service)
	u, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatalf("Location %q: %v", w.Header().Get("Location"), err)
	}
	if u.Host != "portal.example.com" || u.Path != "/login" || u.Fragment != "" {
		t.Fatalf("Location %q is not the portal login page", u)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		t.Fatalf("query %q: %v", u.RawQuery, err)
	}
	return q
}

func assertOnlyLoginParams(t *testing.T, q url.Values, appCode, service string) {
	t.Helper()
	if len(q) != 3 || len(q["protocol"]) != 1 || len(q["app_code"]) != 1 || len(q["service"]) != 1 ||
		q.Get("protocol") != "cas" || q.Get("app_code") != appCode || q.Get("service") != service {
		t.Fatalf("login query = %v, want protocol=cas app_code=%q service=%q and nothing else", q, appCode, service)
	}
}

func TestRedirectToLogin_ServiceAndAppCodeSurvive(t *testing.T) {
	for name, tc := range map[string]struct{ appCode, service string }{
		"plain":              {"app1", "https://app.example.com/cb"},
		"query":              {"app1", "https://app.example.com/cb?a=1&b=2"},
		"fragment":           {"app1", "https://app.example.com/cb#/home?x=1"},
		"already escaped":    {"app1", "https://app.example.com/cb?next=%2Fa%26b%3Fc"},
		"space and plus":     {"app1", "https://app.example.com/cb?q=a b+c"},
		"non-ASCII":          {"app1", "https://app.example.com/回调?名=值"},
		"injected in value":  {"app1", "https://app.example.com/cb?x=1&protocol=oidc&return_to=https://evil.example/"},
		"app code injection": {"app1&return_to=/x#y", "https://app.example.com/cb"},
	} {
		t.Run(name, func(t *testing.T) {
			assertOnlyLoginParams(t, loginBounce(t, tc.appCode, tc.service), tc.appCode, tc.service)
		})
	}
}

// Through the real endpoint: a registered service with its own query reaches
// the portal unchanged.
func TestCASLogin_BounceKeepsTheServiceQuery(t *testing.T) {
	const service = logoutTestService + "?a=1&b=2"
	e := newLogoutEnv(t, logoutTestIssuer, logoutTestPortal, nil)
	w := httptest.NewRecorder()
	e.engine.ServeHTTP(w, httptest.NewRequest(http.MethodGet,
		"/protocol/cas/app1/login?service="+url.QueryEscape(service), nil))
	u, err := url.Parse(w.Header().Get("Location"))
	if err != nil || w.Code != http.StatusFound {
		t.Fatalf("status=%d location=%q err=%v", w.Code, w.Header().Get("Location"), err)
	}
	assertOnlyLoginParams(t, u.Query(), "app1", service)
}
