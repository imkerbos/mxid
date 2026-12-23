package saml

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"

	"github.com/imkerbos/mxid/internal/protocol/resolver"
	"github.com/imkerbos/mxid/pkg/urlswap"
)

const (
	sloTestIssuer = "https://idp.example.com"
	sloTestPortal = "https://portal.example.com"
	sloTestACS    = "https://sp.example.com/acs"
)

// sloEnv is a SAML handler on real routes with a live protocol SSO session.
type sloEnv struct {
	engine *gin.Engine
	rdb    *redis.Client
	h      *Handler
	sid    string
}

func newSLOEnv(t *testing.T, issuer, portal, spCert string) *sloEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	rdb := miniredisClient(t)
	sessions := resolver.NewSessionResolver(rdb)
	sess, err := sessions.CreateSSOSession(context.Background(), 5, 1, "pwd", "192.0.2.1", "ua")
	if err != nil {
		t.Fatalf("CreateSSOSession: %v", err)
	}
	// No slo_url: the SP has nowhere to receive a LogoutResponse, so even a
	// recognised LogoutRequest reaches the RelayState rule.
	appRes := relayTestHandler(t, map[string]any{
		"sp_entity_id": "sp", "acs_url": sloTestACS, "sp_cert": spCert,
	}).appRes
	h := NewHandler(issuer, portal, appRes, nil, sessions, nil, nil, nil)
	engine := gin.New()
	h.RegisterRoutes(engine.Group("/protocol"))
	return &sloEnv{engine: engine, rdb: rdb, h: h, sid: sess.ID}
}

func (e *sloEnv) slo(method, rawParams string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	const path = "/protocol/saml/aws/slo"
	req := httptest.NewRequest(http.MethodGet, path+"?"+rawParams, nil)
	if method == http.MethodPost {
		req = httptest.NewRequest(http.MethodPost, path, strings.NewReader(rawParams))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.AddCookie(&http.Cookie{Name: "mxid_proto_sid", Value: e.sid})
	if mutate != nil {
		mutate(req)
	}
	w := httptest.NewRecorder()
	e.engine.ServeHTTP(w, req)
	return w
}

func (e *sloEnv) sessionAlive(t *testing.T) bool {
	t.Helper()
	sess, err := resolver.NewSessionResolver(e.rdb).GetProtocolSSOSession(context.Background(), e.sid)
	if err != nil {
		t.Fatalf("GetProtocolSSOSession: %v", err)
	}
	return sess != nil
}

func assertSLOSessionCleared(t *testing.T, e *sloEnv, w *httptest.ResponseRecorder) {
	t.Helper()
	if e.sessionAlive(t) {
		t.Fatal("protocol SSO session survived logout")
	}
	for _, ck := range w.Result().Cookies() {
		if ck.Name == "mxid_proto_sid" && ck.Value == "" && ck.MaxAge < 0 {
			return
		}
	}
	t.Fatalf("protocol SSO cookie not cleared: %q", w.Header().Values("Set-Cookie"))
}

func assertSLORedirect(t *testing.T, e *sloEnv, w *httptest.ResponseRecorder, want string) {
	t.Helper()
	assertSLOSessionCleared(t, e, w)
	if w.Code != http.StatusFound || w.Header().Get("Location") != want {
		t.Fatalf("status=%d location=%q body=%s, want 302 to %q",
			w.Code, w.Header().Get("Location"), w.Body.String(), want)
	}
	if json.Valid(w.Body.Bytes()) || strings.Contains(w.Header().Get("Content-Type"), "json") {
		t.Fatalf("logout answered JSON: %s", w.Body.String())
	}
}

func testLogoutRequest() string {
	return base64.StdEncoding.EncodeToString([]byte(
		`<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="req-1">` +
			`<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">sp</saml:Issuer>` +
			`</samlp:LogoutRequest>`))
}

func TestSLO_LandsOnPortalOrAcceptedRelayState(t *testing.T) {
	const home = sloTestPortal + "/"
	request := testLogoutRequest()
	for _, tc := range []struct {
		name   string
		method string
		params url.Values
		want   string
	}{
		{"nothing to follow", http.MethodGet, url.Values{}, home},
		{"nothing to follow, POST", http.MethodPost, url.Values{}, home},
		{"foreign RelayState", http.MethodGet, url.Values{"RelayState": {"https://evil.example/"}}, home},
		{"foreign RelayState, POST", http.MethodPost, url.Values{"RelayState": {"https://evil.example/"}}, home},
		{"foreign RelayState from a known SP", http.MethodGet,
			url.Values{"SAMLRequest": {request}, "RelayState": {"https://evil.example/"}}, home},
		{"undecodable LogoutRequest", http.MethodGet, url.Values{"SAMLRequest": {"!!!"}}, home},
		{"accepted RelayState", http.MethodGet,
			url.Values{"SAMLRequest": {request}, "RelayState": {"https://sp.example.com/bye"}}, "https://sp.example.com/bye"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newSLOEnv(t, sloTestIssuer, sloTestPortal, "")
			assertSLORedirect(t, e, e.slo(tc.method, tc.params.Encode(), nil), tc.want)
		})
	}
}

// A forged LogoutRequest stays an error: it neither signs the user out nor
// lands them anywhere.
func TestSLO_BadSignatureIsNotARedirect(t *testing.T) {
	sp, other := newTestCert(t), newTestCert(t)
	for name, query := range map[string]string{
		"unsigned":  url.Values{"SAMLRequest": {testLogoutRequest()}}.Encode(),
		"wrong key": signedRedirectQuery(t, other.key, testLogoutRequest(), "", false),
	} {
		t.Run(name, func(t *testing.T) {
			e := newSLOEnv(t, sloTestIssuer, sloTestPortal, sp.certPEM)
			w := e.slo(http.MethodGet, query, nil)
			if w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" {
				t.Fatalf("status=%d location=%q, want 400 without a redirect", w.Code, w.Header().Get("Location"))
			}
			if !e.sessionAlive(t) || len(w.Result().Cookies()) != 0 {
				t.Fatal("a forged LogoutRequest signed the user out")
			}
		})
	}
}

// The localhost portal is the case where the other redirects of this handler
// substitute the request Host; the logout landing must not.
func TestSLO_LandingIgnoresRequestHeaders(t *testing.T) {
	for _, portal := range []string{sloTestPortal, "http://localhost:3501"} {
		t.Run(portal, func(t *testing.T) {
			e := newSLOEnv(t, sloTestIssuer, portal, "")
			w := e.slo(http.MethodGet, "", func(r *http.Request) {
				r.Host = "evil.example"
				r.Header.Set("X-Forwarded-Host", "evil.example")
				r.Header.Set("X-Forwarded-Proto", "http")
				r.Header.Set("Forwarded", "host=evil.example")
				r.Header.Set("Referer", "https://evil.example/")
			})
			assertSLORedirect(t, e, w, portal+"/")
		})
	}
}

func TestSLO_LandingFollowsConfiguredURLs(t *testing.T) {
	t.Run("runtime override wins", func(t *testing.T) {
		e := newSLOEnv(t, sloTestIssuer, sloTestPortal, "")
		e.h.SetURLProvider(func(context.Context) urlswap.URLs { return urlswap.URLs{Portal: "https://sso.example.org"} })
		assertSLORedirect(t, e, e.slo(http.MethodGet, "", nil), "https://sso.example.org/")
	})
	t.Run("no portal falls back to the issuer", func(t *testing.T) {
		e := newSLOEnv(t, sloTestIssuer, "", "")
		assertSLORedirect(t, e, e.slo(http.MethodGet, "", nil), sloTestIssuer+"/")
	})
	t.Run("nothing configured does not redirect", func(t *testing.T) {
		e := newSLOEnv(t, "", "", "")
		w := e.slo(http.MethodGet, "", nil)
		assertSLOSessionCleared(t, e, w)
		if w.Code != http.StatusOK || w.Header().Get("Location") != "" {
			t.Fatalf("status=%d location=%q, want 200 without a redirect", w.Code, w.Header().Get("Location"))
		}
	})
}
