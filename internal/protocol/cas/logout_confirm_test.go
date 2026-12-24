package cas

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/imkerbos/mxid/internal/middleware"
	"github.com/imkerbos/mxid/internal/protocol/resolver"
)

const casLogoutPath = "/protocol/cas/app1/logout"

// fetchedBy sets the headers a browser sends with a request it makes for
// another site's page.
func fetchedBy(site, mode, dest, referer string) func(*http.Request) {
	return func(r *http.Request) {
		for name, v := range map[string]string{
			"Sec-Fetch-Site": site, "Sec-Fetch-Mode": mode, "Sec-Fetch-Dest": dest, "Referer": referer,
		} {
			r.Header.Del(name)
			if v != "" {
				r.Header.Set(name, v)
			}
		}
	}
}

func crossSiteNavigation(referer string) func(*http.Request) {
	return fetchedBy("cross-site", "navigate", "document", referer)
}

func (e *logoutEnv) sessionAlive(t *testing.T) bool {
	t.Helper()
	sess, err := resolver.NewSessionResolver(e.rdb).GetProtocolSSOSession(context.Background(), e.sid)
	if err != nil {
		t.Fatalf("GetProtocolSSOSession: %v", err)
	}
	return sess != nil
}

func assertConfirmationPage(t *testing.T, e *logoutEnv, w *httptest.ResponseRecorder) {
	t.Helper()
	if !e.sessionAlive(t) || len(w.Result().Cookies()) != 0 {
		t.Fatal("an unconfirmed request signed the user out")
	}
	if w.Code != http.StatusOK || w.Header().Get("Location") != "" ||
		!strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") || !strings.Contains(w.Body.String(), "<form") {
		t.Fatalf("status=%d location=%q type=%q body=%s, want the confirmation page",
			w.Code, w.Header().Get("Location"), w.Header().Get("Content-Type"), w.Body.String())
	}
}

var (
	hiddenField = regexp.MustCompile(`<input type="hidden" name="([^"]*)" value="([^"]*)">`)
	formAction  = regexp.MustCompile(`<form method="post" action="([^"]*)">`)
	styleBlock  = regexp.MustCompile(`(?s)<style>(.*?)</style>`)
)

// pageForm is what the browser would submit when the user confirms.
func pageForm(t *testing.T, w *httptest.ResponseRecorder) (action string, form url.Values) {
	t.Helper()
	m := formAction.FindStringSubmatch(w.Body.String())
	if m == nil {
		t.Fatalf("no form on the page: %s", w.Body.String())
	}
	form = url.Values{}
	for _, f := range hiddenField.FindAllStringSubmatch(w.Body.String(), -1) {
		form.Add(html.UnescapeString(f[1]), html.UnescapeString(f[2]))
	}
	return html.UnescapeString(m[1]), form
}

func (e *logoutEnv) submit(action string, form url.Values, sid string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, action, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "mxid_proto_sid", Value: sid})
	fetchedBy("same-origin", "navigate", "document", "")(req)
	if mutate != nil {
		mutate(req)
	}
	w := httptest.NewRecorder()
	e.engine.ServeHTTP(w, req)
	return w
}

func TestCASLogout_WhoMayActWithoutConfirmation(t *testing.T) {
	const evil = "https://evil.example/"
	for _, tc := range []struct {
		name      string
		mutate    func(*http.Request)
		immediate bool
	}{
		{"typed or bookmarked", fetchedBy("none", "navigate", "document", ""), true},
		{"same origin", fetchedBy("same-origin", "navigate", "document", ""), true},
		{"same site", fetchedBy("same-site", "navigate", "document", ""), true},
		{"link on the app", crossSiteNavigation("https://app.example.com/account?x=1"), true},
		{"link on the app, origin-only Referer", crossSiteNavigation("https://app.example.com/"), true},
		{"link on the app, explicit default port", crossSiteNavigation("https://APP.example.com:443/"), true},
		{"Origin of the app instead of a Referer", func(r *http.Request) {
			crossSiteNavigation("")(r)
			r.Header.Set("Origin", "https://app.example.com")
		}, true},

		{"image on this site", fetchedBy("same-origin", "no-cors", "image", ""), false},
		{"fetch from this site", fetchedBy("same-origin", "cors", "empty", ""), false},
		{"iframe on this site", fetchedBy("same-origin", "navigate", "iframe", ""), false},
		{"image on the same site", fetchedBy("same-site", "no-cors", "image", ""), false},
		{"iframe on the same site", fetchedBy("same-site", "navigate", "iframe", ""), false},
		{"document that is no navigation, same site", fetchedBy("same-site", "no-cors", "document", ""), false},
		{"image not started by a page", fetchedBy("none", "no-cors", "image", ""), false},
		{"not started by a page, no destination", fetchedBy("none", "navigate", "", ""), false},
		{"not started by a page, no mode", fetchedBy("none", "", "document", ""), false},

		{"no Referer", crossSiteNavigation(""), false},
		{"another site", crossSiteNavigation(evil), false},
		{"look-alike host", crossSiteNavigation("https://app.example.com.evil.example/"), false},
		{"app host as user name", crossSiteNavigation("https://app.example.com@evil.example/"), false},
		{"user name before the app host", crossSiteNavigation("https://evil.example@app.example.com/"), false},
		{"app URL in the query", crossSiteNavigation(evil + "?u=https://app.example.com/"), false},
		{"other scheme", crossSiteNavigation("http://app.example.com/"), false},
		{"other port", crossSiteNavigation("https://app.example.com:8443/"), false},
		{"sub-domain", crossSiteNavigation("https://x.app.example.com/"), false},
		{"path as Referer", crossSiteNavigation("/account"), false},
		{"opaque Origin", func(r *http.Request) {
			crossSiteNavigation("")(r)
			r.Header.Set("Origin", "null")
		}, false},
		{"other site's Referer beside the app's Origin", func(r *http.Request) {
			crossSiteNavigation(evil)(r)
			r.Header.Set("Origin", "https://app.example.com")
		}, false},
		{"image on the app", fetchedBy("cross-site", "no-cors", "image", "https://app.example.com/"), false},
		{"iframe on the app", fetchedBy("cross-site", "navigate", "iframe", "https://app.example.com/"), false},
		{"fetch from the app", fetchedBy("cross-site", "cors", "empty", "https://app.example.com/"), false},
		{"image on another site", fetchedBy("cross-site", "no-cors", "image", evil), false},
		{"no Sec-Fetch headers", fetchedBy("", "", "", ""), false},
		{"no Sec-Fetch headers, app Referer", fetchedBy("", "", "", "https://app.example.com/"), false},
		{"unknown Sec-Fetch-Site", fetchedBy("bogus", "navigate", "document", ""), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newLogoutEnv(t, logoutTestIssuer, logoutTestPortal, nil)
			w := e.logout("app1", logoutTestService, tc.mutate)
			if tc.immediate {
				assertLogoutRedirect(t, e, w, logoutTestService)
				return
			}
			assertConfirmationPage(t, e, w)
		})
	}
}

// Without the app there is nothing to compare a Referer with, and the page must
// not tell which app codes exist.
func TestCASLogout_UnknownAppLooksTheSame(t *testing.T) {
	var pages []string
	for _, code := range []string{"app1", "nope"} {
		e := newLogoutEnv(t, logoutTestIssuer, logoutTestPortal, nil)
		w := e.logout(code, "", crossSiteNavigation("https://evil.example/"))
		assertConfirmationPage(t, e, w)
		page := hiddenField.ReplaceAllString(w.Body.String(), "")
		pages = append(pages, strings.ReplaceAll(page, "/cas/"+code+"/", "/cas/CODE/"))
	}
	if pages[0] != pages[1] {
		t.Errorf("pages differ:\n%s\n---\n%s", pages[0], pages[1])
	}
}

func TestCASLogout_ConfirmedLandsAsUsual(t *testing.T) {
	const home = logoutTestPortal + "/"
	for _, tc := range []struct{ name, service, want string }{
		{"accepted service", logoutTestService + "?a=1&b=2", logoutTestService + "?a=1&b=2"},
		{"foreign service", "https://evil.example/", home},
		{"no service", "", home},
	} {
		for _, oldBrowser := range []bool{false, true} {
			name := tc.name
			if oldBrowser {
				name += ", no Sec-Fetch headers"
			}
			t.Run(name, func(t *testing.T) {
				e := newLogoutEnv(t, logoutTestIssuer, logoutTestPortal, nil)
				w := e.logout("app1", tc.service, crossSiteNavigation(""))
				assertConfirmationPage(t, e, w)
				action, form := pageForm(t, w)
				if action != casLogoutPath || form.Get("service") != tc.service {
					t.Fatalf("action=%q form=%v", action, form)
				}
				var mutate func(*http.Request)
				if oldBrowser {
					mutate = fetchedBy("", "", "", "")
				}
				assertLogoutRedirect(t, e, e.submit(action, form, e.sid, mutate), tc.want)
			})
		}
	}
}

func TestCASLogout_ConfirmationIsNotForgeable(t *testing.T) {
	page := func(t *testing.T) (*logoutEnv, url.Values) {
		e := newLogoutEnv(t, logoutTestIssuer, logoutTestPortal, nil)
		_, form := pageForm(t, e.logout("app1", logoutTestService, crossSiteNavigation("")))
		return e, form
	}
	noHeaders := fetchedBy("", "", "", "")

	t.Run("wrong token", func(t *testing.T) {
		e, form := page(t)
		form.Set("confirm_token", strings.Repeat("0", len(form.Get("confirm_token"))))
		// Same-origin or not, a confirmation is judged by its token.
		assertConfirmationPage(t, e, e.submit(casLogoutPath, form, e.sid, nil))
		assertConfirmationPage(t, e, e.submit(casLogoutPath, form, e.sid, noHeaders))
	})
	t.Run("empty token", func(t *testing.T) {
		e, form := page(t)
		form.Set("confirm_token", "")
		assertConfirmationPage(t, e, e.submit(casLogoutPath, form, e.sid, noHeaders))
	})
	t.Run("no token", func(t *testing.T) {
		e, form := page(t)
		form.Del("confirm_token")
		assertConfirmationPage(t, e, e.submit(casLogoutPath, form, e.sid, noHeaders))
	})
	t.Run("token in the query of a link", func(t *testing.T) {
		e, form := page(t)
		assertConfirmationPage(t, e, e.logout("app1", "", func(r *http.Request) {
			crossSiteNavigation("")(r)
			r.URL.RawQuery = form.Encode()
		}))
	})
	for _, site := range []string{"cross-site", "same-site", "none"} {
		t.Run(site+" form", func(t *testing.T) {
			e, form := page(t)
			assertConfirmationPage(t, e, e.submit(casLogoutPath, form, e.sid, fetchedBy(site, "navigate", "document", "")))
		})
	}
	t.Run("another session's token", func(t *testing.T) {
		e, form := page(t)
		other, err := resolver.NewSessionResolver(e.rdb).CreateSSOSession(context.Background(), 6, 1, "pwd", "192.0.2.2", "ua")
		if err != nil {
			t.Fatal(err)
		}
		e.submit(casLogoutPath, form, other.ID, noHeaders)
		if sess, _ := resolver.NewSessionResolver(e.rdb).GetProtocolSSOSession(context.Background(), other.ID); sess == nil {
			t.Fatal("a token minted for one session ended another")
		}
	})
	t.Run("replayed", func(t *testing.T) {
		e, form := page(t)
		// Put the session back, so that only the spent token can stop the replay.
		key := "mxid:session:protocol:" + e.sid
		stored, err := e.rdb.Get(context.Background(), key).Bytes()
		if err != nil {
			t.Fatal(err)
		}
		assertLogoutRedirect(t, e, e.submit(casLogoutPath, form, e.sid, noHeaders), logoutTestService)
		if err := e.rdb.Set(context.Background(), key, stored, 0).Err(); err != nil {
			t.Fatal(err)
		}
		assertConfirmationPage(t, e, e.submit(casLogoutPath, form, e.sid, noHeaders))
	})
}

func TestCASLogout_StoreFailureKeepsTheSession(t *testing.T) {
	e := newLogoutEnv(t, logoutTestIssuer, logoutTestPortal, nil)
	_, form := pageForm(t, e.logout("app1", "", crossSiteNavigation("")))
	_ = e.rdb.Close()
	for name, w := range map[string]*httptest.ResponseRecorder{
		"asking":     e.logout("app1", "", crossSiteNavigation("")),
		"confirming": e.submit(casLogoutPath, form, e.sid, fetchedBy("", "", "", "")),
	} {
		if w.Code != http.StatusServiceUnavailable || len(w.Result().Cookies()) != 0 || w.Header().Get("Location") != "" {
			t.Errorf("%s: status=%d cookies=%v", name, w.Code, w.Result().Cookies())
		}
	}
}

// With no session there is nothing to confirm; the browser goes on as before,
// and a server-side caller is never handed a page or a stored token.
func TestCASLogout_NothingToSignOutOf(t *testing.T) {
	e := newLogoutEnv(t, logoutTestIssuer, logoutTestPortal, nil)
	before := e.rdb.DBSize(context.Background()).Val()
	for _, sid := range []string{"", "expired"} {
		w := e.logout("app1", logoutTestService, func(r *http.Request) {
			fetchedBy("", "", "", "")(r)
			r.Header.Del("Cookie")
			if sid != "" {
				r.AddCookie(&http.Cookie{Name: "mxid_proto_sid", Value: sid})
			}
		})
		if w.Code != http.StatusFound || w.Header().Get("Location") != logoutTestService {
			t.Errorf("sid=%q: status=%d location=%q", sid, w.Code, w.Header().Get("Location"))
		}
	}
	if after := e.rdb.DBSize(context.Background()).Val(); after != before || !e.sessionAlive(t) {
		t.Errorf("stored keys %d -> %d, session alive %v", before, after, e.sessionAlive(t))
	}
}

func TestCASLogout_PageEscapesParameters(t *testing.T) {
	for _, service := range []string{
		`"><script>alert(1)</script>`,
		`https://evil.example/"onmouseover="alert(1)`,
		`javascript:alert(1)`,
		`</form><form action=https://evil.example/>`,
	} {
		t.Run(service, func(t *testing.T) {
			e := newLogoutEnv(t, logoutTestIssuer, logoutTestPortal, nil)
			w := e.logout("app1", service, crossSiteNavigation(""))
			assertConfirmationPage(t, e, w)
			body := w.Body.String()
			if strings.Contains(body, "<script") || strings.Contains(body, `"onmouseover`) ||
				strings.Count(body, "<form") != 1 || strings.Contains(body, `href="javascript`) {
				t.Fatalf("the service reached the page unescaped: %s", body)
			}
			action, form := pageForm(t, w)
			if form.Get("service") != service {
				t.Fatalf("service travels as %q, want %q", form.Get("service"), service)
			}
			assertLogoutRedirect(t, e, e.submit(action, form, e.sid, nil), logoutTestPortal+"/")
		})
	}
}

// The page is served behind the same middleware as in production.
func TestCASLogout_PageHeaders(t *testing.T) {
	gin.SetMode(gin.TestMode)
	rdb := miniredisClient(t)
	sess, err := resolver.NewSessionResolver(rdb).CreateSSOSession(context.Background(), 5, 1, "pwd", "192.0.2.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	engine := gin.New()
	engine.Use(middleware.SecurityHeaders(true))
	Register(engine.Group("/protocol"), logoutTestIssuer, logoutTestPortal, rdb,
		logoutAppResolver{stubAppResolver{app: casAppConfig(9, false, logoutTestService)}, nil},
		stubIdentityResolver{}, resolver.NewSessionResolver(rdb), nil, nil, nil, zap.NewNop())
	e := &logoutEnv{engine: engine, rdb: rdb, sid: sess.ID}
	w := e.logout("app1", "", crossSiteNavigation(""))
	assertConfirmationPage(t, e, w)

	h := w.Header()
	for name, want := range map[string]string{
		"Cache-Control":          "no-store",
		"X-Frame-Options":        "DENY",
		"X-Content-Type-Options": "nosniff",
		"Referrer-Policy":        "strict-origin-when-cross-origin",
	} {
		if got := h.Values(name); len(got) != 1 || got[0] != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	csp := h.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "frame-ancestors 'none'", "base-uri 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	// form-action also covers where the confirmed POST redirects to, so any
	// value here would strand the browser on its way back to the app.
	if strings.Contains(csp, "form-action") || strings.Contains(csp, "unsafe") || strings.Contains(csp, "script-src") {
		t.Errorf("CSP = %q", csp)
	}
	// The browser hashes exactly what stands between the tags.
	m := styleBlock.FindStringSubmatch(w.Body.String())
	if m == nil {
		t.Fatal("no style block")
	}
	sum := sha256.Sum256([]byte(m[1]))
	if want := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"; !strings.Contains(csp, want) {
		t.Errorf("CSP %q does not allow the page's own style %s", csp, want)
	}
	for _, banned := range []string{"<script", " style=", " onclick", " onload", "src="} {
		if strings.Contains(w.Body.String(), banned) {
			t.Errorf("page contains %q", banned)
		}
	}
	if !strings.Contains(w.Body.String(), `href="`+logoutTestPortal+`/"`) {
		t.Error("Cancel does not lead to the portal")
	}
}

func TestCASLogout_PageLanguage(t *testing.T) {
	for _, tc := range []struct{ accept, lang, text string }{
		{"en-GB,en;q=0.9", `<html lang="en">`, "Sign out of MXID?"},
		{"zh-CN,zh;q=0.9,en;q=0.8", `<html lang="zh-Hans">`, "退出 MXID？"},
		{"zh", `<html lang="zh-Hans">`, "退出 MXID？"},
		{"en;q=0.2,zh-CN;q=0.9", `<html lang="zh-Hans">`, "退出 MXID？"},
		{"fr", `<html lang="en">`, "Sign out of MXID?"},
		{"", `<html lang="en">`, "Sign out of MXID?"},
		{";;q=!", `<html lang="en">`, "Sign out of MXID?"},
	} {
		t.Run(tc.accept, func(t *testing.T) {
			e := newLogoutEnv(t, logoutTestIssuer, logoutTestPortal, nil)
			w := e.logout("app1", "", func(r *http.Request) {
				crossSiteNavigation("")(r)
				r.Header.Set("Accept-Language", tc.accept)
			})
			if b := w.Body.String(); !strings.Contains(b, tc.lang) || !strings.Contains(b, tc.text) {
				t.Errorf("want %s and %q in %s", tc.lang, tc.text, b)
			}
		})
	}
}

func TestCASLogout_PageNamesTheConfiguredProduct(t *testing.T) {
	e := newLogoutEnv(t, logoutTestIssuer, logoutTestPortal, nil)
	e.module.Handler.SetProductName(func(context.Context) string { return "Acme <b>ID</b>" })
	body := e.logout("app1", "", crossSiteNavigation("")).Body.String()
	if !strings.Contains(body, "<h1>Sign out of Acme &lt;b&gt;ID&lt;/b&gt;?</h1>") {
		t.Errorf("product name missing or unescaped: %s", body)
	}
}

// Being sent here over and over leaves one short-lived token, not a pile.
func TestCASLogout_OneTokenPerSession(t *testing.T) {
	ctx := context.Background()
	e := newLogoutEnv(t, logoutTestIssuer, logoutTestPortal, nil)
	before := e.rdb.DBSize(ctx).Val()
	for range 5 {
		assertConfirmationPage(t, e, e.logout("app1", "", crossSiteNavigation("")))
	}
	if after := e.rdb.DBSize(ctx).Val(); after != before+1 {
		t.Errorf("stored keys %d -> %d, want one more", before, after)
	}
	if ttl := e.rdb.TTL(ctx, "ssologout:"+e.sid).Val(); ttl <= 0 || ttl > 10*time.Minute {
		t.Errorf("token TTL = %v", ttl)
	}
}

// A browser that loads the address ahead of time has not signed anyone out, and
// what it loaded must still work if the user then goes there.
func TestCASLogout_PrefetchChangesNothing(t *testing.T) {
	for name, header := range map[string][2]string{
		"prefetch":             {"Sec-Purpose", "prefetch"},
		"prerender":            {"Sec-Purpose", "prefetch;prerender"},
		"prerender alone":      {"Sec-Purpose", "prerender"},
		"through a proxy":      {"Sec-Purpose", "prefetch;anonymous-client-ip"},
		"other case":           {"Sec-Purpose", "Prefetch"},
		"older browser":        {"Purpose", "prefetch"},
		"older Mozilla":        {"X-Moz", "prefetch"},
		"beside another value": {"Purpose", "x, prefetch"},
	} {
		for from, headers := range map[string]func(*http.Request){
			"address bar":     fetchedBy("none", "navigate", "document", ""),
			"this site":       fetchedBy("same-origin", "navigate", "document", ""),
			"the app":         crossSiteNavigation("https://app.example.com/"),
			"unknown browser": fetchedBy("", "", "", ""),
		} {
			t.Run(name+", "+from, func(t *testing.T) {
				e := newLogoutEnv(t, logoutTestIssuer, logoutTestPortal, nil)
				before := e.rdb.DBSize(context.Background()).Val()
				w := e.logout("app1", logoutTestService, func(r *http.Request) {
					headers(r)
					r.Header.Set(header[0], header[1])
				})
				assertConfirmationPage(t, e, w)
				if after := e.rdb.DBSize(context.Background()).Val(); after != before {
					t.Errorf("stored keys %d -> %d", before, after)
				}
				if got := w.Header().Get("Cache-Control"); got != "no-store" {
					t.Errorf("Cache-Control = %q", got)
				}
				action, form := pageForm(t, w)
				if form.Has("confirm_token") {
					t.Fatal("a prefetched page carries a token")
				}
				assertLogoutRedirect(t, e, e.submit(action, form, e.sid, nil), logoutTestService)
			})
		}
	}
	t.Run("does not spend a token", func(t *testing.T) {
		e := newLogoutEnv(t, logoutTestIssuer, logoutTestPortal, nil)
		action, form := pageForm(t, e.logout("app1", "", crossSiteNavigation("")))
		assertConfirmationPage(t, e, e.submit(action, form, e.sid, func(r *http.Request) { r.Header.Set("Sec-Purpose", "prefetch") }))
		assertLogoutRedirect(t, e, e.submit(action, form, e.sid, nil), logoutTestPortal+"/")
	})
	t.Run("another purpose is none of ours", func(t *testing.T) {
		e := newLogoutEnv(t, logoutTestIssuer, logoutTestPortal, nil)
		w := e.logout("app1", "", func(r *http.Request) { r.Header.Set("Purpose", "x") })
		assertLogoutRedirect(t, e, w, logoutTestPortal+"/")
	})
}

func TestCASLogout_DisabledAppIsNotTrusted(t *testing.T) {
	for _, status := range []int{0, 2} {
		e := newLogoutEnv(t, logoutTestIssuer, logoutTestPortal, nil)
		app := casAppConfig(9, false, logoutTestService)
		app.Status = status
		e.module.Handler.appRes = stubAppResolver{app: app}
		assertConfirmationPage(t, e, e.logout("app1", "", crossSiteNavigation("https://app.example.com/")))
		// The user still can.
		assertLogoutRedirect(t, e, e.logout("app1", "", nil), logoutTestPortal+"/")
	}
}

func TestCASLogout_OverlongServiceIsDropped(t *testing.T) {
	longest := logoutTestService + "/" + strings.Repeat("a", 4096-len(logoutTestService)-1)
	for name, tc := range map[string]struct{ service, echoed, want string }{
		"at the limit":   {longest, longest, longest},
		"over the limit": {longest + "a", "", logoutTestPortal + "/"},
		"megabytes":      {strings.Repeat("a", 3<<20), "", logoutTestPortal + "/"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newLogoutEnv(t, logoutTestIssuer, logoutTestPortal, nil)
			w := e.submit(casLogoutPath, url.Values{"service": {tc.service}}, e.sid, crossSiteNavigation(""))
			assertConfirmationPage(t, e, w)
			action, form := pageForm(t, w)
			if form.Get("service") != tc.echoed || w.Body.Len() > 16<<10 {
				t.Fatalf("page of %d bytes repeats a service of %d", w.Body.Len(), len(form.Get("service")))
			}
			assertLogoutRedirect(t, e, e.submit(action, form, e.sid, nil), tc.want)
			// The same without the page in between.
			e = newLogoutEnv(t, logoutTestIssuer, logoutTestPortal, nil)
			assertLogoutRedirect(t, e, e.submit(casLogoutPath, url.Values{"service": {tc.service}}, e.sid, nil), tc.want)
		})
	}
}
