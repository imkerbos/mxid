package saml

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	crewjam "github.com/crewjam/saml"
	"go.uber.org/zap"

	"github.com/imkerbos/mxid/pkg/errcode"
)

// deflatedPadding deflates doc followed by n spaces, which cost almost nothing
// on the wire and stay valid XML.
func deflatedPadding(t *testing.T, doc string, n int) string {
	t.Helper()
	var buf bytes.Buffer
	fw, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte(doc))
	chunk := bytes.Repeat([]byte(" "), 1<<20)
	for ; n > 0; n -= len(chunk) {
		_, _ = fw.Write(chunk[:min(n, len(chunk))])
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func authnRequestEl(id string) *etree.Element {
	return (&crewjam.AuthnRequest{
		ID: id, Version: "2.0", IssueInstant: time.Now().UTC(),
		AssertionConsumerServiceURL: sloTestACS,
		Issuer:                      &crewjam.Issuer{Value: sloSPEntityID},
	}).Element()
}

func (e *sloEnv) sso(method string, params url.Values) *httptest.ResponseRecorder {
	const path = "/protocol/saml/aws/sso"
	r := httptest.NewRequest(http.MethodGet, path+"?"+params.Encode(), nil)
	if method == http.MethodPost {
		r = httptest.NewRequest(http.MethodPost, path, strings.NewReader(params.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	w := httptest.NewRecorder()
	e.engine.ServeHTTP(w, r)
	return w
}

func assertSSORefused(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), strconv.Itoa(errcode.NumBadRequest)) ||
		!strings.Contains(w.Body.String(), "invalid SAMLRequest") {
		t.Fatalf("status=%d location=%q body=%s, want 400 invalid SAMLRequest", w.Code, w.Header().Get("Location"), w.Body.String())
	}
}

// Measured by what is allocated, not by how long it takes.
func TestDecodeSAMLRequest_CutsOffAnInflatingPayload(t *testing.T) {
	const inflated = 64 << 20
	bomb := deflatedPadding(t, elXML(t, authnRequestEl("req-1")), inflated)
	if len(bomb) > 2*maxSAMLRequestXML {
		t.Fatalf("premise: %d bytes on the wire would be refused for their own size", len(bomb))
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := decodeSAMLRequest(bomb)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, errSAMLRequestTooLarge) {
		t.Fatalf("err = %v, want errSAMLRequestTooLarge", err)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 4<<20 {
		t.Fatalf("allocated %d bytes for a payload bounded at %d", got, maxSAMLRequestXML)
	}
}

func TestDecodeSAMLRequest_Bound(t *testing.T) {
	doc := `<AuthnRequest ID="a"/>`
	exact := doc + strings.Repeat(" ", maxSAMLRequestXML-len(doc))
	for name, tc := range map[string]struct {
		payload string
		ok      bool
	}{
		"plain, at the bound":    {b64(exact), true},
		"plain, one over":        {b64(exact + " "), false},
		"deflated, at the bound": {deflatedPadding(t, doc, maxSAMLRequestXML-len(doc)), true},
		"deflated, one over":     {deflatedPadding(t, doc, maxSAMLRequestXML-len(doc)+1), false},
		// The decoder skips line breaks, so only the length on the wire shows.
		"too long before decoding": {b64(doc) + strings.Repeat("\n", 1<<20), false},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := decodeSAMLRequest(tc.payload)
			if tc.ok && (err != nil || len(got) != maxSAMLRequestXML) {
				t.Fatalf("got %d bytes, %v", len(got), err)
			}
			if !tc.ok && !errors.Is(err, errSAMLRequestTooLarge) {
				t.Fatalf("err = %v, want errSAMLRequestTooLarge", err)
			}
		})
	}
}

func TestSSO_OversizedRequestIsRefused(t *testing.T) {
	doc := elXML(t, authnRequestEl("req-1"))
	for name, payload := range map[string]string{
		"inflates past the bound": deflatedPadding(t, doc, 8<<20),
		"plain past the bound":    b64(doc + strings.Repeat(" ", maxSAMLRequestXML)),
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			t.Run(name+", "+method, func(t *testing.T) {
				e := newSPEnv(t, "", "")
				assertSSORefused(t, e.sso(method, url.Values{"SAMLRequest": {payload}}))
			})
		}
	}
}

func TestSSO_DoctypeBehindPaddingIsRefused(t *testing.T) {
	const doctype = `<!DOCTYPE r [<!ENTITY x "y">]>`
	doc := elXML(t, authnRequestEl("req-1"))
	for name, xml := range map[string]string{
		"at the front":           doctype + doc,
		"padded, within bound":   strings.Repeat(" ", 60<<10) + doctype + doc,
		"padded past 64 KiB":     strings.Repeat(" ", 64<<10) + doctype + doc,
		"padded with a comment":  "<!--" + strings.Repeat("x", 60<<10) + "-->" + doctype + doc,
		"lower case, padded":     strings.Repeat("\n", 62<<10) + strings.ToLower(doctype[:9]) + doctype[9:] + doc,
		"padded far past 64 KiB": strings.Repeat(" ", 200<<10) + doctype + doc,
	} {
		for _, payload := range []string{b64(xml), deflatedPadding(t, xml, 0)} {
			t.Run(name, func(t *testing.T) {
				e := newSPEnv(t, "", "")
				assertSSORefused(t, e.sso(http.MethodPost, url.Values{"SAMLRequest": {payload}}))
			})
		}
	}
}

// The scan itself has no blind spot: ParseSPMetadata hands it documents larger
// than a SAMLRequest may be.
func TestContainsDoctype_ScansTheWholePayload(t *testing.T) {
	if !containsDoctype([]byte(strings.Repeat(" ", 200<<10) + "<!DOCTYPE x>")) {
		t.Fatal("a DOCTYPE behind padding was missed")
	}
}

func TestSSO_LegitimateRequestsAreAccepted(t *testing.T) {
	sp := newTestCert(t)
	signed := signEl(t, authnRequestEl("req-1"), sp)
	// A long chain with every certificate embedded.
	large := signed.Copy()
	x509Data := large.FindElement("./Signature/KeyInfo/X509Data")
	for range 25 {
		x509Data.CreateElement("ds:X509Certificate").SetText(sp.certB64)
	}
	if n := len(elXML(t, large)); n < 20<<10 {
		t.Fatalf("premise: only %d bytes", n)
	}
	for name, el := range map[string]*etree.Element{
		"unsigned": authnRequestEl("req-1"), "signed": signed, "signed, large": large,
	} {
		for method, payload := range map[string]string{
			http.MethodGet: deflatedPadding(t, elXML(t, el), 0), http.MethodPost: b64(elXML(t, el)),
		} {
			t.Run(name+", "+method, func(t *testing.T) {
				e := newSPEnv(t, "", sp.certPEM)
				w := e.sso(method, url.Values{"SAMLRequest": {payload}})
				if w.Code != http.StatusFound || !strings.Contains(w.Header().Get("Location"), "request_id=req-1") {
					t.Fatalf("status=%d location=%q body=%s, want the login bounce", w.Code, w.Header().Get("Location"), w.Body.String())
				}
			})
		}
	}
}

// /resume never needs the blob, but a request that brings one there gets it
// parsed, so it is held to the same bound.
func TestSSOResume_OversizedBlobIsRefused(t *testing.T) {
	e := newSPEnv(t, "", "")
	e.h.idRes = stubIdentity{}
	e.h.logger = zap.NewNop()
	for name, payload := range map[string]string{
		"oversized": deflatedPadding(t, elXML(t, authnRequestEl("req-1")), 1<<20),
		"DOCTYPE":   deflatedPadding(t, `<!DOCTYPE r>`+elXML(t, authnRequestEl("req-1")), 0),
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/protocol/saml/aws/resume?"+
				url.Values{"request_id": {"req-1"}, "SAMLRequest": {payload}}.Encode(), nil)
			r.AddCookie(&http.Cookie{Name: "mxid_proto_sid", Value: e.sid})
			w := httptest.NewRecorder()
			e.engine.ServeHTTP(w, r)
			assertSSORefused(t, w)
		})
	}
}
