package externalidp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/datatypes"

	"github.com/imkerbos/mxid/pkg/ee/registry"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/session"
)

func addCookies(req *http.Request, cks []*http.Cookie) {
	for _, ck := range cks {
		if ck.Value != "" {
			req.AddCookie(ck)
		}
	}
}

func hasSessionCookie(w *httptest.ResponseRecorder) bool {
	for _, ck := range w.Result().Cookies() {
		if ck.Name == "mxid_proto_sid" && ck.Value != "" {
			return true
		}
	}
	return false
}

const bindingOrigin = "https://id.example.com"

// bindingEnv runs the public routes where register.go mounts them, so cookie
// paths are matched as a browser would match them.
type bindingEnv struct {
	*finishEnv
	t    *testing.T
	step string // "mfa" or "link"
	tok  string
	// park is the callback's response, jar the browser that received it.
	park *httptest.ResponseRecorder
	jar  http.CookieJar
}

func newBindingEnv(t *testing.T, step string) *bindingEnv {
	t.Helper()
	e := &bindingEnv{t: t, step: step}
	e.finishEnv = newFinishEnv(t, func(o *PortalHandlerOpts) {
		o.CookieName, o.CookieDomain, o.CookieSecure = "mxid_portal_sid", "example.com", true
		o.PortalURL = bindingOrigin
		idp := &ExternalIDP{ID: 555, TenantID: finishTenant, Type: "flowtest", Code: "p1", Status: StatusEnabled, Config: datatypes.JSON("{}")}
		flow := flowService(t, o.Svc.rdb, idp, ExternalIdentity{ProviderType: "flowtest", ProviderID: "p1", ExternalID: "ext-1", Username: "alice"})
		o.Svc.repo, o.Svc.registry = flow.repo, flow.registry
		o.Resolver = &flowResolver{userID: finishUser}
		o.MFAChallengeRequired = func(context.Context, int64, int64) bool { return true }
		if step == "link" {
			o.Resolver = &linkResolver{candidate: finishUser}
		}
		o.VerifyStepUpTOTP = func(_ context.Context, _ int64, _, code string) error {
			if code != "123456" {
				return errTestBadCode
			}
			return nil
		}
	})
	e.r = gin.New()
	NewPortalHandler(e.opts).RegisterRoutes(e.r.Group("/api/v1/portal-public"), nil)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	e.jar = jar
	if w := e.send(jar, http.MethodGet, "/p1/start", nil); w.Code != http.StatusFound {
		t.Fatalf("start: %d %s", w.Code, w.Body.String())
	}
	state := onlyState(t, e.svc.rdb)
	e.park = e.send(jar, http.MethodGet, "/p1/callback?code=x&state="+state, nil)
	if e.tok = extractQuery(e.park.Header().Get("Location"), "ext_"+step); e.tok == "" {
		t.Fatalf("not parked: %d %s", e.park.Code, e.park.Header().Get("Location"))
	}
	return e
}

func (e *bindingEnv) send(jar http.CookieJar, method, path string, body any) *httptest.ResponseRecorder {
	e.t.Helper()
	raw, _ := json.Marshal(body)
	full := bindingOrigin + "/api/v1/portal-public/auth/external" + path
	req := httptest.NewRequest(method, full, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	u, _ := url.Parse(full)
	addCookies(req, jar.Cookies(u))
	w := httptest.NewRecorder()
	e.r.ServeHTTP(w, req)
	jar.SetCookies(u, w.Result().Cookies())
	return w
}

// routes are the four that read the parked entry, for a token.
func (e *bindingEnv) routes(jar http.CookieJar, tok string) map[string]func() *httptest.ResponseRecorder {
	read := "/link/preview"
	if e.step == "mfa" {
		read = "/mfa/options"
	}
	post := func(path string, body map[string]any) func() *httptest.ResponseRecorder {
		body["token"] = tok
		return func() *httptest.ResponseRecorder { return e.send(jar, http.MethodPost, "/"+e.step+path, body) }
	}
	return map[string]func() *httptest.ResponseRecorder{
		"read":   func() *httptest.ResponseRecorder { return e.send(jar, http.MethodGet, read+"?token="+tok, nil) },
		"verify": post("/verify", map[string]any{"code": "123456"}),
		"begin":  post("/webauthn/begin", map[string]any{}),
		"finish": post("/webauthn/finish", map[string]any{"ceremony": "c", "credential": map[string]any{}}),
	}
}

func (e *bindingEnv) untouched() {
	e.t.Helper()
	if n := e.sessions(e.t, session.NamespacePortal) + e.sessions(e.t, session.NamespaceProtocol); n != 0 || e.binds.Load() != 0 {
		e.t.Fatalf("%d sessions, %d bindings for another browser", n, e.binds.Load())
	}
}

// refused checks that every route answers jar exactly as it answers a token
// that never existed, sets no cookie and spends nothing.
func (e *bindingEnv) refused(what string, jar http.CookieJar) {
	e.t.Helper()
	unknown := e.routes(jar, "no-such-token")
	for name, call := range e.routes(jar, e.tok) {
		got, ref := call(), unknown[name]()
		var b struct{ Code int }
		_ = json.Unmarshal(got.Body.Bytes(), &b)
		if got.Code != http.StatusBadRequest || b.Code != errcode.NumInputRejected {
			e.t.Fatalf("%s %s: %d %s", what, name, got.Code, got.Body.String())
		}
		if got.Code != ref.Code || got.Body.String() != ref.Body.String() || got.Header().Get("Content-Type") != ref.Header().Get("Content-Type") {
			e.t.Fatalf("%s %s: %q tells the token exists (unknown: %q)", what, name, got.Body.String(), ref.Body.String())
		}
		if len(got.Result().Cookies()) != 0 {
			e.t.Fatalf("%s %s: cookies %v", what, name, got.Result().Cookies())
		}
	}
	e.untouched()
}

func (e *bindingEnv) cookieName() string {
	if e.step == "link" {
		return pendingLinkCookie
	}
	return pendingMFACookie
}

func pendingCookieIn(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, ck := range w.Result().Cookies() {
		if ck.Name == name {
			return ck
		}
	}
	return nil
}

// A parked login belongs to the browser that started it. Someone else who is
// sent the URL, whether they hold no secret or the one of a login of their
// own, learns nothing and spends nothing; the browser it belongs to finishes.
func TestParkedLoginBelongsToItsBrowser(t *testing.T) {
	for _, step := range []string{"mfa", "link"} {
		for _, finish := range []string{"verify", "finish"} {
			t.Run(step+"/"+finish, func(t *testing.T) {
				e := newBindingEnv(t, step)

				ck := pendingCookieIn(e.park, e.cookieName())
				ttl := map[string]time.Duration{"mfa": pendingMFATTL, "link": pendingLinkTTL}[step]
				if ck == nil || !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteLaxMode || ck.Domain != "example.com" ||
					ck.MaxAge != int(ttl.Seconds()) || ck.Path != "/api/v1/portal-public/auth/external/"+step || len(ck.Value) != 43 {
					t.Fatalf("cookie = %+v", ck)
				}
				if strings.Contains(e.park.Header().Get("Location"), ck.Value) {
					t.Fatal("the secret is in the URL")
				}

				nobody, _ := cookiejar.New(nil)
				e.refused("no cookie", nobody)
				other := newBindingEnv(t, step)
				e.refused("another login's cookie", other.jar)

				own := e.routes(e.jar, e.tok)
				for _, name := range []string{"read", "begin"} {
					if w := own[name](); w.Code != http.StatusOK {
						t.Fatalf("own browser, %s: %d %s", name, w.Code, w.Body.String())
					}
				}
				w := own[finish]()
				if w.Code != http.StatusOK || e.sessions(t, session.NamespacePortal) != 1 {
					t.Fatalf("own browser: %d %s", w.Code, w.Body.String())
				}
				if cleared := pendingCookieIn(w, e.cookieName()); cleared == nil || cleared.MaxAge >= 0 || cleared.Path != ck.Path || cleared.Domain != ck.Domain {
					t.Fatalf("cookie not cleared: %+v", cleared)
				}
				// The session cookies keep the SameSite they always had here.
				for _, name := range []string{"mxid_portal_sid", "mxid_proto_sid"} {
					if s := pendingCookieIn(w, name); s == nil || s.SameSite != 0 {
						t.Fatalf("%s = %+v", name, s)
					}
				}
			})
		}
	}
}

// A refused proof keeps both the entry and the cookie for the retry.
func TestWrongCodeKeepsTheBrowserBinding(t *testing.T) {
	for _, step := range []string{"mfa", "link"} {
		e := newBindingEnv(t, step)
		w := e.send(e.jar, http.MethodPost, "/"+step+"/verify", map[string]string{"token": e.tok, "code": "000000"})
		if w.Code != http.StatusBadRequest || pendingCookieIn(w, e.cookieName()) != nil {
			t.Fatalf("%s wrong code: %d %v", step, w.Code, w.Result().Cookies())
		}
		if w := e.routes(e.jar, e.tok)["verify"](); w.Code != http.StatusOK {
			t.Fatalf("%s retry: %d %s", step, w.Code, w.Body.String())
		}
	}
}

// An entry with no hash (parked by an older version, or tampered with) is
// answerable by no one, with or without a cookie.
func TestParkedEntryWithoutABrowserHashIsDead(t *testing.T) {
	for _, step := range []string{"mfa", "link"} {
		e := newBindingEnv(t, step)
		prefix := map[string]string{"mfa": pendingMFAPrefix, "link": pendingLinkPrefix}[step]
		ctx := context.Background()
		raw, err := e.svc.rdb.Get(ctx, prefix+e.tok).Bytes()
		if err != nil {
			t.Fatal(err)
		}
		entry := map[string]any{}
		if err := json.Unmarshal(raw, &entry); err != nil || entry["browser_hash"] == "" {
			t.Fatalf("entry %s: %v", raw, err)
		}
		if ck := pendingCookieIn(e.park, e.cookieName()); strings.Contains(string(raw), ck.Value) {
			t.Fatal("the entry stores the secret itself")
		}
		delete(entry, "browser_hash")
		raw, _ = json.Marshal(entry)
		if err := e.svc.rdb.Set(ctx, prefix+e.tok, raw, time.Minute).Err(); err != nil {
			t.Fatal(err)
		}
		nobody, _ := cookiejar.New(nil)
		e.refused(step+" own browser", e.jar)
		e.refused(step+" no cookie", nobody)
	}
}

// A link whose binding is refused has spent its token, so its cookie goes too.
func TestSpentLinkClearsTheCookieEvenWhenBindingFails(t *testing.T) {
	e := newFinishEnv(t, func(o *PortalHandlerOpts) {
		o.BindIdentity = func(context.Context, *registry.BindIdentityInput) error { return registry.ErrExternalIDTaken }
	})
	w := e.finish("link", e.park(t, "link", "/apps"), false)
	if ck := pendingCookieIn(w, pendingLinkCookie); w.Code != http.StatusBadRequest || ck == nil || ck.MaxAge >= 0 {
		t.Fatalf("%d %v", w.Code, w.Result().Cookies())
	}
}
