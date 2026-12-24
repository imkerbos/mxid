package saml

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// The confirmation itself (tokens, headers, languages) is tested in the CAS
// package, which shares it; here is what SAML adds.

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

func assertSLOConfirmationPage(t *testing.T, e *sloEnv, w *httptest.ResponseRecorder) {
	t.Helper()
	if !e.sessionAlive(t) || len(w.Result().Cookies()) != 0 {
		t.Fatal("an unconfirmed request signed the user out")
	}
	if w.Code != http.StatusOK || w.Header().Get("Location") != "" || !strings.Contains(w.Body.String(), "<form") {
		t.Fatalf("status=%d location=%q body=%s, want the confirmation page",
			w.Code, w.Header().Get("Location"), w.Body.String())
	}
}

var sloHiddenField = regexp.MustCompile(`<input type="hidden" name="([^"]*)" value="([^"]*)">`)

func sloPageForm(w *httptest.ResponseRecorder) url.Values {
	form := url.Values{}
	for _, f := range sloHiddenField.FindAllStringSubmatch(w.Body.String(), -1) {
		form.Add(html.UnescapeString(f[1]), html.UnescapeString(f[2]))
	}
	return form
}

func TestSLO_WhoMayActWithoutConfirmation(t *testing.T) {
	unsigned := b64(elXML(t, logoutRequestEl("req-7", sloSPEntityID)))
	params := map[string]string{
		"plain sign-out":       "",
		"unverifiable request": url.Values{"SAMLRequest": {unsigned}}.Encode(),
	}
	for _, tc := range []struct {
		name      string
		mutate    func(*http.Request)
		immediate bool
	}{
		{"typed or bookmarked", fetchedBy("none", "navigate", "document", ""), true},
		{"same site", fetchedBy("same-site", "navigate", "document", ""), true},
		{"page on the ACS host", crossSiteNavigation("https://sp.example.com/"), true},
		{"page on the SLO host", crossSiteNavigation("https://logout.example.net/bye"), true},

		{"no Referer", crossSiteNavigation(""), false},
		{"another site", crossSiteNavigation("https://evil.example/"), false},
		{"look-alike host", crossSiteNavigation("https://sp.example.com.evil.example/"), false},
		{"other scheme", crossSiteNavigation("http://sp.example.com/"), false},
		{"other port", crossSiteNavigation("https://sp.example.com:8443/"), false},
		{"image on the app", fetchedBy("cross-site", "no-cors", "image", "https://sp.example.com/"), false},
		{"no Sec-Fetch headers", fetchedBy("", "", "", ""), false},
	} {
		for kind, query := range params {
			t.Run(tc.name+", "+kind, func(t *testing.T) {
				e := newSPEnv(t, "https://logout.example.net/slo", "")
				w := e.slo(http.MethodGet, query, tc.mutate)
				if !tc.immediate {
					assertSLOConfirmationPage(t, e, w)
					return
				}
				assertSLOSessionCleared(t, e, w)
				if w.Code != http.StatusFound {
					t.Fatalf("status=%d, want a redirect", w.Code)
				}
			})
		}
	}
}

// A certificate on file does not vouch for a call that carries no request.
func TestSLO_PlainSignOutOfAnAppWithACertificateIsConfirmed(t *testing.T) {
	e := newSPEnv(t, sloSPSLOURL, newTestCert(t).certPEM)
	assertSLOConfirmationPage(t, e, e.slo(http.MethodGet, "", crossSiteNavigation("")))
}

// The SP's signature is what authorizes the sign-out, whatever page or browser
// the request came from.
func TestSLO_AuthenticatedRequestNeedsNoConfirmation(t *testing.T) {
	sp := newTestCert(t)
	redirect := signedRedirectQuery(t, sp.key, b64(elXML(t, logoutRequestEl("req-7", sloSPEntityID))), "", false)
	post := url.Values{"SAMLRequest": {b64(elXML(t, signEl(t, logoutRequestEl("req-7", sloSPEntityID), sp)))}}
	for name, mutate := range map[string]func(*http.Request){
		"cross-site":           crossSiteNavigation(""),
		"no Sec-Fetch headers": fetchedBy("", "", "", ""),
	} {
		t.Run(name, func(t *testing.T) {
			e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
			assertSLOAnswered(t, e, e.slo(http.MethodGet, redirect, mutate), "req-7")
			e = newSPEnv(t, sloSPSLOURL, sp.certPEM)
			assertSLOAnswered(t, e, e.slo(http.MethodPost, post.Encode(), mutate), "req-7")
		})
	}
	// A request that fails stays an error, never a question to the user.
	e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
	assertSLORejected(t, e, e.slo(http.MethodGet, redirect+"x", crossSiteNavigation("")))
}

// The original message survives the question, on either binding.
func TestSLO_ConfirmedRequestIsAnsweredAsUsual(t *testing.T) {
	unsigned := b64(elXML(t, logoutRequestEl("req-7", sloSPEntityID)))
	deflated, err := deflateBase64([]byte(elXML(t, logoutRequestEl("req-7", sloSPEntityID))))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ method, message string }{
		"redirect binding": {http.MethodGet, deflated},
		"POST binding":     {http.MethodPost, unsigned},
	} {
		t.Run(name, func(t *testing.T) {
			e := newSPEnv(t, sloSPSLOURL, "")
			params := url.Values{"SAMLRequest": {tc.message}, "RelayState": {`"><script>x`}}
			w := e.slo(tc.method, params.Encode(), crossSiteNavigation(""))
			assertSLOConfirmationPage(t, e, w)
			if strings.Contains(w.Body.String(), "<script") {
				t.Fatalf("RelayState reached the page unescaped: %s", w.Body.String())
			}
			w = e.slo(http.MethodPost, sloPageForm(w).Encode(), fetchedBy("same-origin", "navigate", "document", ""))
			assertSLOAnswered(t, e, w, "req-7")
			if u, _ := url.Parse(w.Header().Get("Location")); u.Query().Get("RelayState") != params.Get("RelayState") {
				t.Fatalf("RelayState = %q", u.Query().Get("RelayState"))
			}
		})
	}

	t.Run("RelayState is followed only where it was before", func(t *testing.T) {
		for relay, want := range map[string]string{sloSPBye: sloSPBye, "https://evil.example/": sloTestPortal + "/"} {
			e := newSPEnv(t, "", "")
			w := e.slo(http.MethodGet, url.Values{"SAMLRequest": {unsigned}, "RelayState": {relay}}.Encode(), crossSiteNavigation(""))
			assertSLOConfirmationPage(t, e, w)
			assertSLORedirect(t, e, e.slo(http.MethodPost, sloPageForm(w).Encode(), fetchedBy("", "", "", "")), want)
		}
	})
	t.Run("a wrong token asks again", func(t *testing.T) {
		e := newSPEnv(t, "", "")
		form := sloPageForm(e.slo(http.MethodGet, "", crossSiteNavigation("")))
		form.Set("confirm_token", "x")
		assertSLOConfirmationPage(t, e, e.slo(http.MethodPost, form.Encode(), fetchedBy("same-origin", "navigate", "document", "")))
	})
}
