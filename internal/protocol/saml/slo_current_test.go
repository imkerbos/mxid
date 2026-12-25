package saml

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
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

	"github.com/beevik/etree"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/imkerbos/mxid/pkg/urlswap"
)

const sloTestLocation = sloTestIssuer + "/protocol/saml/aws/slo"

func TestCheckCurrent(t *testing.T) {
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	at := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	good := samlRequestHead{IssueInstant: at(-time.Second), NotOnOrAfter: at(time.Minute)}
	for name, tc := range map[string]struct {
		edit func(*samlRequestHead)
		ok   bool
	}{
		"fresh":                       {func(*samlRequestHead) {}, true},
		"fractional seconds":          {func(r *samlRequestHead) { r.IssueInstant = "2030-01-02T03:04:04.123456789Z" }, true},
		"other time zone":             {func(r *samlRequestHead) { r.IssueInstant = "2030-01-02T04:04:04+01:00" }, true},
		"for this endpoint":           {func(r *samlRequestHead) { r.Destination = sloTestLocation }, true},
		"no NotOnOrAfter":             {func(r *samlRequestHead) { r.NotOnOrAfter = "" }, false},
		"unreadable NotOnOrAfter":     {func(r *samlRequestHead) { r.NotOnOrAfter = "tomorrow" }, false},
		"expired within the skew":     {func(r *samlRequestHead) { r.NotOnOrAfter = at(-2*time.Minute + time.Second) }, true},
		"expired":                     {func(r *samlRequestHead) { r.NotOnOrAfter = at(-2 * time.Minute) }, false},
		"no IssueInstant":             {func(r *samlRequestHead) { r.IssueInstant = "" }, false},
		"unreadable IssueInstant":     {func(r *samlRequestHead) { r.IssueInstant = "0" }, false},
		"five minutes old":            {func(r *samlRequestHead) { r.IssueInstant = at(-5 * time.Minute) }, true},
		"older, though not expired":   {func(r *samlRequestHead) { r.IssueInstant = at(-5*time.Minute - time.Second) }, false},
		"clock ahead within the skew": {func(r *samlRequestHead) { r.IssueInstant = at(2 * time.Minute) }, true},
		"from the future":             {func(r *samlRequestHead) { r.IssueInstant = at(2*time.Minute + time.Second) }, false},
		"far future":                  {func(r *samlRequestHead) { r.IssueInstant = "9999-12-31T23:59:59Z" }, false},
		"another IdP":                 {func(r *samlRequestHead) { r.Destination = "https://other-idp.example/slo" }, false},
		"another app here":            {func(r *samlRequestHead) { r.Destination = sloTestIssuer + "/protocol/saml/other/slo" }, false},
		"longer address":              {func(r *samlRequestHead) { r.Destination = sloTestLocation + "/" }, false},
	} {
		t.Run(name, func(t *testing.T) {
			r := good
			tc.edit(&r)
			if err := r.checkCurrent(now, sloTestLocation); (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok = %v", err, tc.ok)
			}
		})
	}
}

// edited is a LogoutRequest with these attributes set, or removed when empty.
func edited(attrs map[string]string) *etree.Element {
	el := logoutRequestEl("req-7", sloSPEntityID)
	for k, v := range attrs {
		el.RemoveAttr(k)
		if v != "" {
			el.CreateAttr(k, v)
		}
	}
	return el
}

// signedBoth sends el, signed, over either binding with an optional RelayState.
func signedBoth(t *testing.T, sp testCert, el *etree.Element, relay string) map[string]func(*sloEnv, func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	query := signedRedirectQuery(t, sp.key, b64(elXML(t, el)), relay, relay != "")
	form := url.Values{"SAMLRequest": {b64(elXML(t, signEl(t, el.Copy(), sp)))}}
	if relay != "" {
		form.Set("RelayState", relay)
	}
	return map[string]func(*sloEnv, func(*http.Request)) *httptest.ResponseRecorder{
		"redirect": func(e *sloEnv, m func(*http.Request)) *httptest.ResponseRecorder {
			return e.slo(http.MethodGet, query, m)
		},
		"POST": func(e *sloEnv, m func(*http.Request)) *httptest.ResponseRecorder {
			return e.slo(http.MethodPost, form.Encode(), m)
		},
	}
}

var sloFormAction = regexp.MustCompile(`<form method="post" action="([^"]*)">`)

// confirmSLO submits the confirmation page the way a browser does.
func (e *sloEnv) confirmSLO(t *testing.T, page *httptest.ResponseRecorder, mutate func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	m := sloFormAction.FindStringSubmatch(page.Body.String())
	if m == nil {
		t.Fatalf("no form: %s", page.Body.String())
	}
	req := httptest.NewRequest(http.MethodPost, html.UnescapeString(m[1]), strings.NewReader(sloPageForm(page).Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "mxid_proto_sid", Value: e.sid})
	fetchedBy("same-origin", "navigate", "document", "")(req)
	if mutate != nil {
		mutate(req)
	}
	w := httptest.NewRecorder()
	e.engine.ServeHTTP(w, req)
	return w
}

// A signature that is genuine but old, or made for someone else, is worth no
// more than no signature: the user is asked, and may still say yes.
func TestSLO_SignedRequestThatIsNotCurrentIsConfirmed(t *testing.T) {
	sp := newTestCert(t)
	ago := func(d time.Duration) string { return time.Now().UTC().Add(-d).Format(time.RFC3339) }
	for name, attrs := range map[string]map[string]string{
		"replayed later":     {"IssueInstant": ago(time.Hour), "NotOnOrAfter": ago(55 * time.Minute)},
		"expired":            {"NotOnOrAfter": ago(3 * time.Minute)},
		"no NotOnOrAfter":    {"NotOnOrAfter": ""},
		"valid for years":    {"IssueInstant": ago(time.Hour), "NotOnOrAfter": "2999-01-01T00:00:00Z"},
		"no IssueInstant":    {"IssueInstant": ""},
		"broken times":       {"IssueInstant": "x", "NotOnOrAfter": "y"},
		"future":             {"IssueInstant": ago(-time.Hour), "NotOnOrAfter": ago(-2 * time.Hour)},
		"made for elsewhere": {"Destination": "https://other-idp.example/slo"},
	} {
		// Parentheses: legal unencoded in a query, so an encoder that is not Go's
		// leaves them, and rewriting them would break the signature.
		for binding, send := range signedBoth(t, sp, edited(attrs), sloSPBye+"?a=(1)&b=%2F") {
			t.Run(name+", "+binding, func(t *testing.T) {
				core, logs := observer.New(zap.InfoLevel)
				e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
				e.h.logger = zap.New(core)
				page := send(e, crossSiteNavigation("https://evil.example/"))
				assertSLOConfirmationPage(t, e, page)
				if logs.Len() != 1 || strings.Contains(logs.All()[0].Message, sloSPEntityID) {
					t.Fatalf("want one entry with the reason: %+v", logs.All())
				}

				w := e.confirmSLO(t, page, nil)
				assertSLOAnswered(t, e, w, "req-7")
				if u, _ := url.Parse(w.Header().Get("Location")); u.Query().Get("RelayState") != sloSPBye+"?a=(1)&b=%2F" {
					t.Fatalf("RelayState = %q", u.Query().Get("RelayState"))
				}

				// It is no worse off than an unsigned one either.
				e = newSPEnv(t, sloSPSLOURL, sp.certPEM)
				assertSLOAnswered(t, e, send(e, crossSiteNavigation("https://sp.example.com/")), "req-7")
			})
		}
	}
}

func TestSLO_SignedRequestForThisEndpointActsAtOnce(t *testing.T) {
	sp := newTestCert(t)
	for binding, send := range signedBoth(t, sp, edited(map[string]string{"Destination": sloTestLocation}), "") {
		t.Run(binding, func(t *testing.T) {
			e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
			assertSLOAnswered(t, e, send(e, crossSiteNavigation("")), "req-7")
		})
	}
}

// Destination is compared with the configured address, even where development
// lets other addresses follow the request.
func TestSLO_DestinationIsNotComparedWithTheHostHeader(t *testing.T) {
	urlswap.AllowLocalhostSwap(true)
	t.Cleanup(func() { urlswap.AllowLocalhostSwap(false) })
	sp := newTestCert(t)
	host := func(r *http.Request) {
		crossSiteNavigation("")(r)
		r.Host = "other.example"
	}
	for issuer, trusted := range map[string]bool{"http://other.example:3500": false, "http://localhost:3500": true} {
		for binding, send := range signedBoth(t, sp, edited(map[string]string{"Destination": issuer + "/protocol/saml/aws/slo"}), "") {
			t.Run(issuer+", "+binding, func(t *testing.T) {
				e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
				e.h.SetURLProvider(func(context.Context) urlswap.URLs { return urlswap.URLs{Issuer: "http://localhost:3500"} })
				w := send(e, host)
				if !trusted {
					assertSLOConfirmationPage(t, e, w)
					return
				}
				assertSLOAnswered(t, e, w, "req-7")
			})
		}
	}
}

// encoding/xml takes a prefix declaration for an attribute, and exclusive
// canonicalization leaves an unused one out of what is signed.
func TestSLOPost_TimesComeFromTheSignedContent(t *testing.T) {
	sp := newTestCert(t)
	old := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	doc := elXML(t, signEl(t, edited(map[string]string{"IssueInstant": old, "NotOnOrAfter": old}), sp))
	now := time.Now().UTC().Add(time.Minute).Format(time.RFC3339)
	declared := ` xmlns:IssueInstant="` + now + `" xmlns:NotOnOrAfter="` + now + `"`
	end := strings.Index(doc, ">")
	doc = doc[:end] + declared + doc[end:]

	var raw samlRequestHead
	if err := safeXMLDecode([]byte(doc), &raw); err != nil || raw.NotOnOrAfter != now {
		t.Fatalf("premise: the document as posted reads %+v, %v", raw, err)
	}
	e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
	assertSLOConfirmationPage(t, e, e.slo(http.MethodPost, url.Values{"SAMLRequest": {b64(doc)}}.Encode(), crossSiteNavigation("")))
}

// What the page sends back is verified like anything else.
func TestSLO_ConfirmedSignedRequestIsVerifiedAgain(t *testing.T) {
	sp := newTestCert(t)
	send := signedBoth(t, sp, edited(map[string]string{"NotOnOrAfter": ""}), sloSPBye)
	t.Run("redirect", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
		page := send["redirect"](e, crossSiteNavigation(""))
		assertSLORejected(t, e, e.confirmSLO(t, page, func(r *http.Request) {
			r.URL.RawQuery = strings.Replace(r.URL.RawQuery, "bye", "bad", 1)
		}))
	})
	t.Run("the query alone is no confirmation", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
		page := send["redirect"](e, crossSiteNavigation(""))
		assertSLOConfirmationPage(t, e, e.confirmSLO(t, page, fetchedBy("cross-site", "navigate", "document", "")))
	})
	t.Run("only the signed parameters are repeated", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
		query := signedRedirectQuery(t, sp.key, b64(elXML(t, edited(map[string]string{"NotOnOrAfter": ""}))), "", false)
		page := e.slo(http.MethodGet, query+"&marker=%22%3E%3Cscript%3E", crossSiteNavigation(""))
		assertSLOConfirmationPage(t, e, page)
		if strings.Contains(page.Body.String(), "marker") {
			t.Fatalf("unsigned parameter repeated: %s", page.Body.String())
		}
	})
}

// The SP signs the bytes it sends, whichever they are; here ones that end an
// HTML attribute.
func TestSLO_SignedQueryIsEscapedOnThePage(t *testing.T) {
	sp := newTestCert(t)
	q := "SAMLRequest=" + url.QueryEscape(b64(elXML(t, edited(map[string]string{"NotOnOrAfter": ""})))) +
		`&RelayState="><script>x</script>'&SigAlg=` + url.QueryEscape(rsaSHA256SigAlg)
	sum := sha256.Sum256([]byte(q))
	sig, err := rsa.SignPKCS1v15(rand.Reader, sp.key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	q += "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(sig))
	e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
	page := e.slo(http.MethodGet, "", func(r *http.Request) {
		crossSiteNavigation("")(r)
		r.URL.RawQuery = q
	})
	assertSLOConfirmationPage(t, e, page)
	m := sloFormAction.FindStringSubmatch(page.Body.String())
	if strings.Contains(page.Body.String(), "<script") || m == nil || html.UnescapeString(m[1]) != "/protocol/saml/aws/slo?"+q {
		t.Fatalf("query changed or unescaped: %s", page.Body.String())
	}
}

func TestSLO_OverlongParametersAreDropped(t *testing.T) {
	sp := newTestCert(t)
	long := sloSPBye + "?" + strings.Repeat("a", 4096)
	stale := edited(map[string]string{"NotOnOrAfter": ""})

	assertNoRelay := func(t *testing.T, e *sloEnv, w *httptest.ResponseRecorder) {
		t.Helper()
		assertSLOAnswered(t, e, w, "req-7")
		if strings.Contains(w.Header().Get("Location"), "RelayState") {
			t.Fatal("an overlong RelayState was sent on")
		}
	}
	for binding, send := range signedBoth(t, sp, stale, long) {
		t.Run("signed "+binding, func(t *testing.T) {
			e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
			assertNoRelay(t, e, e.confirmSLO(t, send(e, crossSiteNavigation("")), nil))
		})
	}
	t.Run("unsigned", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, "")
		page := e.slo(http.MethodPost, url.Values{"SAMLRequest": {b64(elXML(t, stale))}, "RelayState": {long}}.Encode(), crossSiteNavigation(""))
		assertSLOConfirmationPage(t, e, page)
		if sloPageForm(page).Has("RelayState") {
			t.Fatal("repeated on the page")
		}
		assertNoRelay(t, e, e.confirmSLO(t, page, nil))
	})
	t.Run("without a request", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, "")
		page := e.slo(http.MethodPost, url.Values{"RelayState": {long}}.Encode(), crossSiteNavigation(""))
		assertSLOConfirmationPage(t, e, page)
		if sloPageForm(page).Has("RelayState") {
			t.Fatal("repeated on the page")
		}
	})
	// Too long to repeat and impossible to shorten: signing out still works.
	t.Run("signed query over the bound", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
		page := signedBoth(t, sp, stale, strings.Repeat("a", 70<<10))["redirect"](e, crossSiteNavigation(""))
		assertSLOConfirmationPage(t, e, page)
		if page.Body.Len() > 16<<10 {
			t.Fatalf("page of %d bytes", page.Body.Len())
		}
		assertSLORedirect(t, e, e.confirmSLO(t, page, nil), sloTestPortal+"/")
	})
}

func TestSLO_PrefetchChangesNothing(t *testing.T) {
	sp := newTestCert(t)
	prefetch := func(r *http.Request) {
		fetchedBy("none", "navigate", "document", "")(r)
		r.Header.Set("Sec-Purpose", "prefetch;prerender")
	}
	for binding, send := range signedBoth(t, sp, edited(nil), sloSPBye) {
		t.Run("signed "+binding, func(t *testing.T) {
			e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
			before := e.rdb.DBSize(context.Background()).Val()
			page := send(e, prefetch)
			assertSLOConfirmationPage(t, e, page)
			if after := e.rdb.DBSize(context.Background()).Val(); after != before || sloPageForm(page).Has("confirm_token") {
				t.Fatalf("stored keys %d -> %d, form %v", before, after, sloPageForm(page))
			}
			assertSLOAnswered(t, e, e.confirmSLO(t, page, nil), "req-7")
		})
	}
	t.Run("plain", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, "")
		assertSLOConfirmationPage(t, e, e.slo(http.MethodGet, "", prefetch))
	})
}

func TestSLO_DisabledAppIsNotTrusted(t *testing.T) {
	for name, params := range map[string]string{
		"plain":        "",
		"with request": url.Values{"SAMLRequest": {b64(elXML(t, edited(nil)))}}.Encode(),
	} {
		t.Run(name, func(t *testing.T) {
			e := newSPEnv(t, sloSPSLOURL, "")
			app, err := e.h.appRes.GetApp(context.Background(), "aws")
			if err != nil {
				t.Fatal(err)
			}
			app.Status = 2
			assertSLOConfirmationPage(t, e, e.slo(http.MethodGet, params, crossSiteNavigation("https://sp.example.com/")))
		})
	}
}

// Which message this is gets decided on the content the signature covers. The
// posted document and that content are the same to every parser but for the XML
// declaration, which is not signed: a reader of the posted bytes stops at the
// encoding named there.
func TestSLOPost_MessageTypeIsReadFromTheSignedContent(t *testing.T) {
	sp := newTestCert(t)
	const declaration = `<?xml version="1.0" encoding="iso-8859-1"?>`
	post := func(e *sloEnv, el *etree.Element) *httptest.ResponseRecorder {
		return e.post("", url.Values{"SAMLRequest": {b64(declaration + elXML(t, signEl(t, el, sp)))}})
	}
	if _, err := parseLogoutRequestHead([]byte(declaration + elXML(t, edited(nil)))); err == nil {
		t.Fatal("premise: the posted bytes were expected to be unreadable")
	}
	e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
	assertSLOAnswered(t, e, post(e, edited(nil)), "req-7")
	for name, el := range map[string]*etree.Element{
		"AuthnRequest": spAuthnRequestEl(), "LogoutResponse": logoutResponseEl(), "other namespace": foreignNamespaceEl(),
	} {
		t.Run(name, func(t *testing.T) {
			e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
			assertSLORejected(t, e, post(e, el))
		})
	}
	// A LogoutRequest around a genuinely signed message of another type.
	t.Run("signed content of another type inside a LogoutRequest", func(t *testing.T) {
		inner := signEl(t, spAuthnRequestEl(), sp)
		sig := inner.FindElement("./Signature")
		inner.RemoveChild(sig)
		outer := edited(nil)
		outer.CreateElement("samlp:Extensions").AddChild(inner)
		outer.AddChild(sig)
		e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
		assertSLORejected(t, e, e.post("", url.Values{"SAMLRequest": {b64(elXML(t, outer))}}))
	})
}
