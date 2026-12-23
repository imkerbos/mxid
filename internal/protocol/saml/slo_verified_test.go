package saml

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/imkerbos/mxid/internal/protocol/resolver"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/urlswap"
)

/* ───────────── what was verified is what is used, both bindings ────────── */

// A signed query with anything repeated is refused whole: no logout, no answer.
func TestSLORedirect_RepeatedParametersAreRefused(t *testing.T) {
	sp := newTestCert(t)
	unsigned := b64(elXML(t, logoutRequestEl("req-7", sloSPEntityID)))
	noRelay := signedRedirectQuery(t, sp.key, unsigned, "", false)
	withRelay := signedRedirectQuery(t, sp.key, unsigned, sloSPBye, true)
	extra := url.QueryEscape("https://sp.example.com/unsigned")

	for name, q := range map[string]string{
		"one unsigned RelayState":           noRelay + "&RelayState=" + extra,
		"two unsigned RelayStates":          noRelay + "&RelayState=" + extra + "&RelayState=x",
		"two, second name encoded":          noRelay + "&RelayState=" + extra + "&Relay%53tate=x",
		"two, first name encoded":           noRelay + "&Relay%53tate=" + extra + "&RelayState=x",
		"two, both names encoded":           noRelay + "&Relay%53tate=" + extra + "&%52elayState=x",
		"two, one without a value":          noRelay + "&RelayState=" + extra + "&RelayState",
		"two, in front of the signed ones":  "RelayState=" + extra + "&RelayState=x&" + noRelay,
		"signed RelayState repeated":        withRelay + "&RelayState=" + extra,
		"signed RelayState, encoded copy":   "Relay%53tate=" + extra + "&" + withRelay,
		"signed RelayState, valueless copy": withRelay + "&RelayState",
		"SAMLRequest repeated":              noRelay + "&SAMLRequest=x",
		"SAMLRequest, encoded copy":         "SAMLReque%73t=x&" + noRelay,
		"SAMLRequest, empty copy in front":  "SAMLRequest=&" + noRelay,
		"SigAlg repeated":                   noRelay + "&SigAlg=" + url.QueryEscape(rsaSHA256SigAlg),
		"SigAlg, encoded copy":              noRelay + "&Sig%41lg=x",
		"Signature repeated":                noRelay + "&Signature=x",
		"Signature, encoded copy":           "Signatur%65=x&" + noRelay,
		"identical copy of a signed one":    withRelay + "&RelayState=" + url.QueryEscape(sloSPBye),
		"repeated and unrelated parameters": noRelay + "&a=1&RelayState=" + extra + "&b=2&RelayState=" + extra,
	} {
		for _, sloURL := range []string{"", sloSPSLOURL} {
			t.Run(name+", slo_url="+sloURL, func(t *testing.T) {
				e := newSPEnv(t, sloURL, sp.certPEM)
				assertSLORejected(t, e, e.slo(http.MethodGet, q, nil))
			})
		}
	}

	t.Run("beside a signed body", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
		body := b64(elXML(t, signEl(t, logoutRequestEl("req-7", sloSPEntityID), sp)))
		assertSLORejected(t, e, e.post("RelayState=a&Relay%53tate=b", url.Values{"SAMLRequest": {body}}))
	})
	t.Run("other parameters may repeat", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
		assertSLOAnswered(t, e, e.slo(http.MethodGet, noRelay+"&utm=1&utm=2", nil), "req-7")
	})
}

// The answer carries the RelayState the signature covers, and no other reading
// of the request.
func TestSLORedirect_OnlyVerifiedValuesAreUsed(t *testing.T) {
	sp := newTestCert(t)
	unsigned := b64(elXML(t, logoutRequestEl("req-7", sloSPEntityID)))

	t.Run("the signed RelayState is echoed", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
		w := e.slo(http.MethodGet, signedRedirectQuery(t, sp.key, unsigned, sloSPBye, true), nil)
		assertSLOAnswered(t, e, w, "req-7")
		if u, _ := url.Parse(w.Header().Get("Location")); u.Query().Get("RelayState") != sloSPBye {
			t.Fatalf("RelayState = %q", u.Query().Get("RelayState"))
		}
	})
	// url.ParseQuery drops a pair with a bare ';', so c.Query would find nothing
	// here although the SP signed the value.
	t.Run("read from the signed bytes", func(t *testing.T) {
		q := "SAMLRequest=" + url.QueryEscape(unsigned) + "&RelayState=a;b&SigAlg=" + url.QueryEscape(rsaSHA256SigAlg)
		sum := sha256.Sum256([]byte(q))
		sig, err := rsa.SignPKCS1v15(rand.Reader, sp.key, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
		w := e.slo(http.MethodGet, q+"&Signature="+url.QueryEscape(base64.StdEncoding.EncodeToString(sig)), nil)
		assertSLOAnswered(t, e, w, "req-7")
		if u, _ := url.Parse(w.Header().Get("Location")); u.Query().Get("RelayState") != "a;b" {
			t.Fatalf("RelayState = %q, want the signed one", u.Query().Get("RelayState"))
		}
	})
	t.Run("a RelayState in the body is not", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
		w := e.post(signedRedirectQuery(t, sp.key, unsigned, "", false), url.Values{"RelayState": {sloSPBye}})
		assertSLOAnswered(t, e, w, "req-7")
		if strings.Contains(w.Header().Get("Location"), "RelayState") {
			t.Fatalf("unsigned RelayState signed by the IdP: %q", w.Header().Get("Location"))
		}
	})
}

// storedBlock is an uncompressed DEFLATE block whose five header bytes are also
// valid text, so that a document made of such blocks reads both ways. content
// must be exactly storedBlockLen bytes.
const storedBlockLen = 0x4120

func storedBlock(t *testing.T, final bool, content string) string {
	t.Helper()
	if len(content) != storedBlockLen {
		t.Fatalf("content is %d bytes, want %d", len(content), storedBlockLen)
	}
	first := " " // 0b…000: not final, stored
	if final {
		first = "!" // 0b…001: final, stored
	}
	return first + "\x20\x41\xdf\xbe" + content
}

// One body, two readings: as XML it is the SP's genuinely signed req-7, inflated
// it is an unsigned "evil" from the same Issuer. Verification reads it as XML,
// while the general decoder inflates whatever inflates — so a handler that
// verified the body and then decoded the body again would answer "evil".
func TestSLOPost_BodyThatReadsTwoWaysActsOnTheVerifiedOne(t *testing.T) {
	sp := newTestCert(t)
	signed := elXML(t, signEl(t, logoutRequestEl("req-7", sloSPEntityID), sp))
	evil := elXML(t, logoutRequestEl("evil", sloSPEntityID))

	open := "<!-- " + strings.Repeat("x", storedBlockLen-6) + "-"
	rest := "->" + evil
	rest += strings.Repeat(" ", storedBlockLen-len(rest))
	body := b64(storedBlock(t, false, open) + storedBlock(t, true, rest) + "-->" + signed)

	// The premise: decoded the general way, the body is the unsigned request.
	if id, err := extractRequestID(body); err != nil || id != "evil" {
		t.Fatalf("premise: the general decoder reads %q, %v", id, err)
	}

	e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
	assertSLOAnswered(t, e, e.post("", url.Values{"SAMLRequest": {body}}), "req-7")
}

// The ID is compared with the Reference by one parser and read by another, so a
// repeated attribute name is refused even though the SP signed it.
func TestSLOPost_RepeatedAttributeNameIsRefused(t *testing.T) {
	sp := newTestCert(t)
	for name, edit := range map[string]func(*etree.Element){
		"prefixed ID after": func(el *etree.Element) {
			el.CreateAttr("xmlns:x", "urn:example:x")
			el.CreateAttr("x:ID", "evil")
		},
		"prefixed ID before": func(el *etree.Element) {
			el.Attr = append([]etree.Attr{{Space: "samlp", Key: "ID", Value: "evil"}}, el.Attr...)
		},
	} {
		t.Run(name, func(t *testing.T) {
			el := logoutRequestEl("req-7", sloSPEntityID)
			edit(el)
			e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
			assertSLORejected(t, e, e.post("", url.Values{"SAMLRequest": {b64(elXML(t, signEl(t, el, sp)))}}))
		})
	}
	// A namespace declaration is no attribute, but encoding/xml reads it as one,
	// and exclusive canonicalization drops it from what the signature covers.
	t.Run("prefix declared as ID", func(t *testing.T) {
		doc := strings.Replace(elXML(t, signEl(t, logoutRequestEl("req-7", sloSPEntityID), sp)),
			"<samlp:LogoutRequest ", `<samlp:LogoutRequest xmlns:ID="evil" `, 1)
		e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
		assertSLORejected(t, e, e.post("", url.Values{"SAMLRequest": {b64(doc)}}))
	})
}

func TestSoleAttrRefusesARepeatedName(t *testing.T) {
	el := etree.NewElement("a")
	if _, ok := soleAttr(el, "ID"); ok {
		t.Fatal("absent attribute reported present")
	}
	el.CreateAttr("ID", "1")
	if v, ok := soleAttr(el, "ID"); !ok || v != "1" {
		t.Fatalf("got %q, %v", v, ok)
	}
	el.CreateAttr("x:ID", "2")
	if _, ok := soleAttr(el, "ID"); ok {
		t.Fatal("a repeated name was accepted")
	}
}

/* ─────────────────────────── Issuer binding ───────────────────────────── */

// The certificate proves the key, not the sender: a correctly signed request
// that names another entity, or none, changes nothing.
func TestSLO_AuthenticatedRequestMustNameTheApp(t *testing.T) {
	sp := newTestCert(t)
	anonymous := etree.NewElement("samlp:LogoutRequest")
	anonymous.CreateAttr("xmlns:samlp", samlProtocolNS)
	anonymous.CreateAttr("ID", "req-7")
	for name, el := range map[string]*etree.Element{
		"another entity": logoutRequestEl("req-7", "https://other.example.com/metadata"),
		"the app code":   logoutRequestEl("req-7", "aws"),
		"empty Issuer":   logoutRequestEl("req-7", ""),
		"no Issuer":      anonymous,
	} {
		for _, sloURL := range []string{"", sloSPSLOURL} {
			t.Run(name+", redirect, slo_url="+sloURL, func(t *testing.T) {
				e := newSPEnv(t, sloURL, sp.certPEM)
				assertSLORejected(t, e, e.slo(http.MethodGet, signedRedirectQuery(t, sp.key, b64(elXML(t, el)), "", false), nil))
			})
			t.Run(name+", POST, slo_url="+sloURL, func(t *testing.T) {
				e := newSPEnv(t, sloURL, sp.certPEM)
				assertSLORejected(t, e, e.post("", url.Values{"SAMLRequest": {b64(elXML(t, signEl(t, el.Copy(), sp)))}}))
			})
		}
	}
	t.Run("no entity ID on file does not match an empty Issuer", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, "")
		e.h.appRes = codeOnlyApps(t, map[string]map[string]any{
			"aws": {"acs_url": sloTestACS, "slo_url": sloSPSLOURL, "sp_cert": sp.certPEM}})
		assertSLORejected(t, e, e.slo(http.MethodGet, signedRedirectQuery(t, sp.key, b64(elXML(t, anonymous)), "", false), nil))
	})
	t.Run("without a certificate it is still answered", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, "")
		payload := b64(elXML(t, logoutRequestEl("req-7", "https://other.example.com/metadata")))
		assertSLOAnswered(t, e, e.slo(http.MethodGet, url.Values{"SAMLRequest": {payload}}.Encode(), nil), "req-7")
	})
}

/* ───────────────────── lookup and configuration faults ─────────────────── */

// failingApps answers every GetApp with err.
type failingApps struct {
	resolver.AppResolver
	err error
}

func (f failingApps) GetApp(context.Context, string) (*resolver.AppConfig, error) { return nil, f.err }

func assertSLOFault(t *testing.T, e *sloEnv, w *httptest.ResponseRecorder, status, num int, secret string) {
	t.Helper()
	if w.Code != status || w.Header().Get("Location") != "" || !strings.Contains(w.Body.String(), strconv.Itoa(num)) {
		t.Fatalf("status=%d location=%q body=%s, want %d with code %d", w.Code, w.Header().Get("Location"), w.Body.String(), status, num)
	}
	if !e.sessionAlive(t) || len(w.Result().Cookies()) != 0 {
		t.Fatal("a request that could not be judged signed the user out")
	}
	if strings.Contains(w.Body.String(), secret) {
		t.Fatalf("cause sent to the client: %s", w.Body.String())
	}
}

func TestSLO_FailedAppLookupIsNotALogout(t *testing.T) {
	const cause = "dial tcp 192.0.2.7: connection refused"
	request := url.Values{"SAMLRequest": {testLogoutRequest()}}.Encode()
	for name, err := range map[string]error{
		"database down": fmt.Errorf("resolve app by code: %w", errors.New(cause)),
		"timeout":       fmt.Errorf("resolve app by code: %w", context.DeadlineExceeded),
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			t.Run(name+", "+method, func(t *testing.T) {
				core, logs := observer.New(zap.ErrorLevel)
				e := newSPEnv(t, sloSPSLOURL, "")
				e.h.logger = zap.New(core)
				e.h.appRes = failingApps{err: err}
				assertSLOFault(t, e, e.slo(method, request, nil), http.StatusServiceUnavailable, errcode.NumDependencyDown, cause)
				if logs.Len() != 1 || !strings.Contains(fmt.Sprint(logs.All()[0].ContextMap()["error"]), errors.Unwrap(err).Error()) {
					t.Fatalf("the cause must be logged once: %+v", logs.All())
				}
			})
		}
	}
	t.Run("without a SAMLRequest there is nothing to look up", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, "")
		e.h.appRes = failingApps{err: errors.New(cause)}
		assertSLORedirect(t, e, e.slo(http.MethodGet, "", nil), sloTestPortal+"/")
	})
}

func TestSLO_UnknownAppStaysAPlainLogout(t *testing.T) {
	request := url.Values{"SAMLRequest": {testLogoutRequest()}, "RelayState": {sloSPBye}}.Encode()
	t.Run("no such row", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, "")
		e.h.appRes = codeOnlyApps(t, nil)
		assertSLORedirect(t, e, e.slo(http.MethodGet, request, nil), sloTestPortal+"/")
	})
	t.Run("nil without an error", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, "")
		e.h.appRes = failingApps{}
		assertSLORedirect(t, e, e.slo(http.MethodGet, request, nil), sloTestPortal+"/")
	})
}

// rawConfigApps serves one app with protocol_config exactly as given.
type rawConfigApps struct {
	resolver.AppResolver
	raw string
}

func (r rawConfigApps) GetApp(context.Context, string) (*resolver.AppConfig, error) {
	return &resolver.AppConfig{ID: 101, TenantID: 1, Protocol: "saml", Code: "aws", Status: 1, ProtocolConfig: json.RawMessage(r.raw)}, nil
}

// An unreadable config must not look like "no certificate on file".
func TestSLO_UnreadableConfigIsRefused(t *testing.T) {
	head := `{"sp_entity_id":"` + sloSPEntityID + `","acs_url":"` + sloTestACS + `","slo_url":"` + sloSPSLOURL + `"`
	request := url.Values{"SAMLRequest": {b64(elXML(t, logoutRequestEl("req-7", sloSPEntityID)))}}.Encode()
	for name, raw := range map[string]string{
		"sp_cert is an array":  head + `,"sp_cert":["-----BEGIN CERTIFICATE-----"]}`,
		"sp_cert is an object": head + `,"sp_cert":{"pem":"x"}}`,
		"sp_cert is a number":  head + `,"sp_cert":7}`,
		"another key":          head + `,"session_ttl":"soon"}`,
		"not an object":        `[]`,
		"truncated":            head,
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			t.Run(name+", "+method, func(t *testing.T) {
				e := newSPEnv(t, sloSPSLOURL, "")
				e.h.appRes = rawConfigApps{e.h.appRes, raw}
				assertSLOFault(t, e, e.slo(method, request, nil), http.StatusInternalServerError, errcode.NumInternalError, "unmarshal")
			})
		}
	}
	for name, raw := range map[string]string{"null sp_cert": head + `,"sp_cert":null}`, "no sp_cert": head + `}`} {
		t.Run(name, func(t *testing.T) {
			e := newSPEnv(t, sloSPSLOURL, "")
			e.h.appRes = rawConfigApps{e.h.appRes, raw}
			assertSLOAnswered(t, e, e.slo(http.MethodGet, request, nil), "req-7")
		})
	}
}

/* ───────────────────────── RelayState, Host header ─────────────────────── */

func TestSLO_RelayStateWithUserinfoIsNotFollowed(t *testing.T) {
	own := b64(elXML(t, logoutRequestEl("req-7", sloSPEntityID)))
	for _, relay := range []string{"https://evil.example@sp.example.com/", "https://evil.example:443@sp.example.com/bye", "https://@sp.example.com/"} {
		e := newSPEnv(t, "", "")
		w := e.slo(http.MethodGet, url.Values{"SAMLRequest": {own}, "RelayState": {relay}}.Encode(), nil)
		assertSLORedirect(t, e, w, sloTestPortal+"/")
	}
}

// A localhost issuer saved before the settings refused one: in release mode it
// comes out as it is, never with the client's Host in its place.
func TestStoredLocalhostIssuerIgnoresTheHostHeader(t *testing.T) {
	const stored = "http://localhost:3500"
	issuerIn := func(t *testing.T, swap bool) (metadata, logoutResponse string) {
		urlswap.AllowLocalhostSwap(swap)
		t.Cleanup(func() { urlswap.AllowLocalhostSwap(false) })
		e := newSPEnv(t, sloSPSLOURL, "")
		e.h.SetURLProvider(func(context.Context) urlswap.URLs { return urlswap.URLs{Issuer: stored} })
		host := func(r *http.Request) { r.Host = "other.example" }

		w := e.slo(http.MethodGet, url.Values{"SAMLRequest": {b64(elXML(t, logoutRequestEl("req-7", sloSPEntityID)))}}.Encode(), host)
		assertSLOAnswered(t, e, w, "req-7")
		u, _ := url.Parse(w.Header().Get("Location"))
		logoutResponse = decodeSAMLRedirectParam(t, u.Query().Get("SAMLResponse"))

		r := httptest.NewRequest(http.MethodGet, "/protocol/saml/aws/metadata", nil)
		host(r)
		w = httptest.NewRecorder()
		e.engine.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("metadata: %d", w.Code)
		}
		return w.Body.String(), logoutResponse
	}
	t.Run("release", func(t *testing.T) {
		md, resp := issuerIn(t, false)
		for _, doc := range []string{md, resp} {
			if strings.Contains(doc, "other.example") || !strings.Contains(doc, stored) {
				t.Fatalf("issuer follows the Host header: %s", doc)
			}
		}
	})
	t.Run("development keeps the swap", func(t *testing.T) {
		md, resp := issuerIn(t, true)
		for _, doc := range []string{md, resp} {
			if !strings.Contains(doc, "http://other.example:3500") {
				t.Fatalf("not swapped: %s", doc)
			}
		}
	})
}
