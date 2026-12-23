package saml

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // builds the SHA-1 messages the verifier must refuse
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	crewjam "github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/imkerbos/mxid/pkg/errcode"
)

const (
	sloSPEntityID = "https://sp.example.com/metadata" // deliberately not the app code
	sloSPSLOURL   = "https://sp.example.com/slo"
	sloSPBye      = "https://sp.example.com/bye"
)

// newSPEnv serves one app, code "aws", whose entity ID differs from its code.
func newSPEnv(t *testing.T, sloURL, spCert string) *sloEnv {
	t.Helper()
	e := newSLOEnv(t, sloTestIssuer, sloTestPortal, "")
	e.h.appRes = codeOnlyApps(t, map[string]map[string]any{
		"aws": {"sp_entity_id": sloSPEntityID, "acs_url": sloTestACS, "slo_url": sloURL, "sp_cert": spCert},
	})
	return e
}

// post sends a form POST to the app's SLO endpoint with an optional query.
func (e *sloEnv) post(query string, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/protocol/saml/aws/slo?"+query, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "mxid_proto_sid", Value: e.sid})
	w := httptest.NewRecorder()
	e.engine.ServeHTTP(w, req)
	return w
}

func assertSLORejected(t *testing.T, e *sloEnv, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" {
		t.Fatalf("status=%d location=%q, want 400 without a redirect", w.Code, w.Header().Get("Location"))
	}
	if !strings.Contains(w.Body.String(), strconv.Itoa(errcode.NumSignatureFailed)) {
		t.Fatalf("body=%s, want NumSignatureFailed", w.Body.String())
	}
	if !e.sessionAlive(t) || len(w.Result().Cookies()) != 0 {
		t.Fatal("a rejected LogoutRequest signed the user out")
	}
}

// assertSLOAnswered checks the LogoutResponse redirect and that it answers wantID.
func assertSLOAnswered(t *testing.T, e *sloEnv, w *httptest.ResponseRecorder, wantID string) {
	t.Helper()
	loc := w.Header().Get("Location")
	if w.Code != http.StatusFound || !strings.HasPrefix(loc, sloSPSLOURL+"?") {
		t.Fatalf("status=%d location=%q body=%s, want a LogoutResponse redirect", w.Code, loc, w.Body.String())
	}
	assertSLOSessionCleared(t, e, w)
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	if xml := decodeSAMLRedirectParam(t, u.Query().Get("SAMLResponse")); !strings.Contains(xml, `InResponseTo="`+wantID+`"`) {
		t.Fatalf("LogoutResponse does not answer %q: %s", wantID, xml)
	}
}

func logoutRequestEl(id, issuer string) *etree.Element {
	return (&crewjam.LogoutRequest{
		ID: id, Version: "2.0", IssueInstant: time.Now().UTC(),
		Issuer: &crewjam.Issuer{Value: issuer},
		NameID: &crewjam.NameID{Value: "alice"},
	}).Element()
}

func parseCert(t *testing.T, certPEM string) *x509.Certificate {
	t.Helper()
	der, err := pemCertBytes(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// signEl signs el and returns it parsed back: goxmldsig appends the Signature
// without etree's bookkeeping, and removing a child would then remove another.
func signEl(t *testing.T, el *etree.Element, c testCert) *etree.Element {
	t.Helper()
	signed, err := signSAMLElement(el, c.key, parseCert(t, c.certPEM))
	if err != nil {
		t.Fatal(err)
	}
	return reparse(t, signed)
}

func reparse(t *testing.T, el *etree.Element) *etree.Element {
	t.Helper()
	doc := etree.NewDocument()
	if err := doc.ReadFromString(elXML(t, el)); err != nil {
		t.Fatal(err)
	}
	return doc.Root()
}

func elXML(t *testing.T, el *etree.Element) string {
	t.Helper()
	doc := etree.NewDocument()
	doc.SetRoot(el.Copy())
	out, err := doc.WriteToString()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// resign applies mutate to the SignedInfo of an already signed element and
// signs it again with key, so the result differs from a good message only in
// what the signer declared.
func resign(t *testing.T, signed *etree.Element, key *rsa.PrivateKey, mutate func(signedInfo *etree.Element)) *etree.Element {
	t.Helper()
	signed = signed.Copy()
	si := signed.FindElement("./Signature/SignedInfo")
	mutate(si)
	detached := si.Copy()
	detached.CreateAttr("xmlns:ds", dsig.Namespace)
	c14n := dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if si.FindElement("./CanonicalizationMethod").SelectAttrValue("Algorithm", "") == string(dsig.CanonicalXML11AlgorithmId) {
		// Inclusive: every namespace in scope is rendered.
		detached.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")
		c14n = dsig.MakeC14N11Canonicalizer()
	}
	canonical, err := c14n.Canonicalize(detached)
	if err != nil {
		t.Fatal(err)
	}
	h := crypto.SHA256
	if strings.HasSuffix(si.FindElement("./SignatureMethod").SelectAttrValue("Algorithm", ""), "#rsa-sha1") {
		h = crypto.SHA1
	}
	sum := h.New()
	sum.Write(canonical)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, h, sum.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	signed.FindElement("./Signature/SignatureValue").SetText(base64.StdEncoding.EncodeToString(sig))
	return signed
}

func TestSLOPost_SignedRequestIsAccepted(t *testing.T) {
	sp := newTestCert(t)
	good := signEl(t, logoutRequestEl("req-7", sloSPEntityID), sp)

	noKeyInfo := good.Copy()
	noKeyInfo.FindElement("./Signature").RemoveChild(noKeyInfo.FindElement("./Signature/KeyInfo"))

	// A KeyInfo without a certificate: only the registered certificate counts.
	keyName := noKeyInfo.Copy()
	keyName.FindElement("./Signature").CreateElement("ds:KeyInfo").CreateElement("ds:KeyName").SetText("k1")

	// Signed by the library a real Go SP uses.
	lib := &crewjam.LogoutRequest{
		ID: "req-7", Version: "2.0", IssueInstant: time.Now().UTC(),
		Issuer: &crewjam.Issuer{Value: sloSPEntityID}, NameID: &crewjam.NameID{Value: "alice"},
	}
	if err := (&crewjam.ServiceProvider{
		Key: sp.key, Certificate: parseCert(t, sp.certPEM), SignatureMethod: dsig.RSASHA256SignatureMethod,
	}).SignLogoutRequest(lib); err != nil {
		t.Fatal(err)
	}

	for name, payload := range map[string]string{
		"with certificate":   b64(elXML(t, good)),
		"without KeyInfo":    b64(elXML(t, noKeyInfo)),
		"KeyInfo by name":    b64(elXML(t, keyName)),
		"crewjam SP":         b64(elXML(t, lib.Element())),
		"unpadded base64":    base64.RawStdEncoding.EncodeToString([]byte(elXML(t, good))),
		"resigned unchanged": b64(elXML(t, resign(t, good, sp.key, func(*etree.Element) {}))), // proves resign itself is sound
	} {
		t.Run(name, func(t *testing.T) {
			e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
			assertSLOAnswered(t, e, e.post("", url.Values{"SAMLRequest": {payload}}), "req-7")
		})
	}
}

func TestSLOPost_UnverifiedRequestIsRefused(t *testing.T) {
	sp, other := newTestCert(t), newTestCert(t)
	good := signEl(t, logoutRequestEl("req-7", sloSPEntityID), sp)
	goodXML := elXML(t, good)

	replace := func(old, repl string) string {
		out := strings.Replace(goodXML, old, repl, 1)
		if out == goodXML {
			t.Fatalf("%q not found in the signed request", old)
		}
		return out
	}

	// Signed by another key while naming the registered certificate.
	impostor := signEl(t, logoutRequestEl("req-7", sloSPEntityID), other)
	impostor.FindElement("./Signature/KeyInfo/X509Data/X509Certificate").SetText(sp.certB64)

	unsigned := elXML(t, logoutRequestEl("evil", sloSPEntityID))

	// Wrapping: a genuinely signed element travels along, the root does not
	// carry the signature over itself.
	wrapWhole := logoutRequestEl("evil", sloSPEntityID)
	wrapWhole.CreateElement("samlp:Extensions").AddChild(good.Copy())

	detached := good.Copy()
	sigEl := detached.FindElement("./Signature")
	detached.RemoveChild(sigEl)
	wrapMoved := logoutRequestEl("evil", sloSPEntityID)
	wrapMoved.AddChild(sigEl.Copy())
	wrapMoved.CreateElement("samlp:Extensions").AddChild(detached.Copy())

	wrapSameID := logoutRequestEl("req-7", "https://other.example.com")
	sig2 := sigEl.Copy()
	sig2.CreateElement("ds:Object").AddChild(detached.Copy())
	wrapSameID.AddChild(sig2)

	wrapForeignRoot := etree.NewElement("bundle")
	wrapForeignRoot.AddChild(good.Copy())
	wrapForeignRoot.AddChild(logoutRequestEl("evil", sloSPEntityID))

	// Genuine, but not a direct child of the root.
	withExt := logoutRequestEl("req-7", sloSPEntityID)
	withExt.CreateElement("samlp:Extensions")
	sigNested := signEl(t, withExt, sp)
	moved := sigNested.FindElement("./Signature")
	sigNested.FindElement("./Extensions").AddChild(moved)

	// The digest covers the comment; extracting text around one is error-prone.
	withComments := func(si *etree.Element) {
		si.FindElement("./Reference/Transforms").ChildElements()[1].CreateAttr("Algorithm",
			string(dsig.CanonicalXML10ExclusiveWithCommentsAlgorithmId))
	}

	// One transform more than the two SAML allows; dsig would let it pass.
	extraTransform := func(si *etree.Element) {
		trs := si.FindElement("./Reference/Transforms")
		extra := trs.ChildElements()[1].Copy()
		extra.CreateAttr("Algorithm", string(dsig.CanonicalXML11AlgorithmId))
		trs.InsertChildAt(1, extra)
	}

	// A second signature next to the genuine one.
	twoSigs := good.Copy()
	twoSigs.AddChild(sigEl.Copy())

	// Properly signed by the SP, but not a LogoutRequest.
	otherMessage := etree.NewElement("samlp:AuthnRequest")
	otherMessage.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")
	otherMessage.CreateAttr("ID", "req-7")
	foreignNS := etree.NewElement("x:LogoutRequest")
	foreignNS.CreateAttr("xmlns:x", "urn:example:other")
	foreignNS.CreateAttr("ID", "req-7")

	setAlg := func(path, alg string) func(*etree.Element) {
		return func(si *etree.Element) { si.FindElement(path).CreateAttr("Algorithm", alg) }
	}
	sha1Digest := func(si *etree.Element) {
		body := good.Copy()
		body.RemoveChild(body.FindElement("./Signature"))
		c, cerr := dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("").Canonicalize(body)
		if cerr != nil {
			t.Fatal(cerr)
		}
		sum := sha1.Sum(c) //nolint:gosec // see import
		si.FindElement("./Reference/DigestMethod").CreateAttr("Algorithm", "http://www.w3.org/2000/09/xmldsig#sha1")
		si.FindElement("./Reference/DigestValue").SetText(base64.StdEncoding.EncodeToString(sum[:]))
	}

	var deflated bytes.Buffer
	fw, _ := flate.NewWriter(&deflated, flate.BestCompression)
	_, _ = fw.Write([]byte(goodXML))
	_ = fw.Close()

	padded := signEl(t, func() *etree.Element {
		el := logoutRequestEl("req-7", sloSPEntityID)
		el.CreateElement("samlp:Extensions").SetText(strings.Repeat("a", 70<<10))
		return el
	}(), sp)

	for name, payload := range map[string]string{
		"unsigned":                       b64(unsigned),
		"tampered ID":                    b64(replace(`ID="req-7"`, `ID="req-8"`)),
		"tampered Issuer":                b64(replace(sloSPEntityID, "https://other.example.com")),
		"tampered NameID":                b64(replace(">alice<", ">bob<")),
		"signed by another key":          b64(elXML(t, signEl(t, logoutRequestEl("req-7", sloSPEntityID), other))),
		"another key, SP certificate":    b64(elXML(t, impostor)),
		"wrapped: signed one nested":     b64(elXML(t, wrapWhole)),
		"wrapped: signature moved up":    b64(elXML(t, wrapMoved)),
		"wrapped: same ID, ds:Object":    b64(elXML(t, wrapSameID)),
		"wrapped: beside a signed one":   b64(elXML(t, wrapForeignRoot)),
		"signature not under the root":   b64(elXML(t, sigNested)),
		"extra transform":                b64(elXML(t, resign(t, good, sp.key, extraTransform))),
		"canonicalization with comments": b64(elXML(t, resign(t, good, sp.key, withComments))),
		"two signatures":                 b64(elXML(t, twoSigs)),
		"signed, other message":          b64(elXML(t, signEl(t, otherMessage, sp))),
		"signed, other namespace":        b64(elXML(t, signEl(t, foreignNS, sp))),
		"RSA-SHA1":                       b64(elXML(t, resign(t, good, sp.key, setAlg("./SignatureMethod", dsig.RSASHA1SignatureMethod)))),
		"SHA-1 digest":                   b64(elXML(t, resign(t, good, sp.key, sha1Digest))),
		"inclusive canonicalization":     b64(elXML(t, resign(t, good, sp.key, setAlg("./CanonicalizationMethod", string(dsig.CanonicalXML11AlgorithmId))))),
		"reference to the whole doc":     b64(elXML(t, resign(t, good, sp.key, func(si *etree.Element) { si.FindElement("./Reference").CreateAttr("URI", "") }))),
		"second reference":               b64(elXML(t, resign(t, good, sp.key, func(si *etree.Element) { si.AddChild(si.FindElement("./Reference").Copy()) }))),
		"DOCTYPE":                        b64(`<!DOCTYPE r [<!ENTITY x "y">]>` + goodXML),
		"over the size bound":            b64(elXML(t, padded)),
		"deflated (redirect encoding)":   base64.StdEncoding.EncodeToString(deflated.Bytes()),
		"not base64":                     "!!!",
		"not XML":                        b64("hello"),
		"unclosed XML":                   b64("<samlp:LogoutRequest"),
		"empty document":                 b64("<!-- -->"),
	} {
		t.Run(name, func(t *testing.T) {
			e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
			assertSLORejected(t, e, e.post("", url.Values{"SAMLRequest": {payload}, "RelayState": {sloSPBye}}))
		})
	}
}

func TestSLOPost_UnusableRegisteredCertificateFailsClosed(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sp"},
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	expired := testCert{key: key, certPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
	payload := b64(elXML(t, signEl(t, logoutRequestEl("req-7", sloSPEntityID), expired)))
	for name, certPEM := range map[string]string{"expired": expired.certPEM, "unparsable": "not a certificate"} {
		t.Run(name, func(t *testing.T) {
			e := newSPEnv(t, sloSPSLOURL, certPEM)
			assertSLORejected(t, e, e.post("", url.Values{"SAMLRequest": {payload}}))
		})
	}
}

// What verification returns is what the handler acts on, so it must be the
// signed content and nothing else of the posted document.
func TestVerifyPostSignatureReturnsTheSignedContent(t *testing.T) {
	sp := newTestCert(t)
	xml := "<!-- outside -->" + elXML(t, signEl(t, logoutRequestEl("req-7", sloSPEntityID), sp))
	encoded, err := verifyPostSignature(b64(xml), sp.certPEM)
	if err != nil {
		t.Fatal(err)
	}
	got, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(got); strings.Contains(s, "Signature") || strings.Contains(s, "outside") || !strings.Contains(s, `ID="req-7"`) {
		t.Fatalf("not the signed content: %s", s)
	}
}

func TestSLO_RequestInBothQueryAndBody(t *testing.T) {
	sp := newTestCert(t)
	signedA := b64(elXML(t, signEl(t, logoutRequestEl("req-a", sloSPEntityID), sp)))
	signedB := b64(elXML(t, signEl(t, logoutRequestEl("req-b", sloSPEntityID), sp)))
	queryA := signedRedirectQuery(t, sp.key, signedA, "", false)

	t.Run("different, each valid", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
		assertSLORejected(t, e, e.post(queryA, url.Values{"SAMLRequest": {signedB}}))
	})
	t.Run("same, query signed", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
		assertSLOAnswered(t, e, e.post(queryA, url.Values{"SAMLRequest": {signedA}}), "req-a")
	})
	t.Run("same, query unsigned", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
		assertSLORejected(t, e, e.post(url.Values{"SAMLRequest": {signedA}}.Encode(), url.Values{"SAMLRequest": {signedA}}))
	})
	t.Run("empty in the query does not hide the body", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
		forged := b64(elXML(t, logoutRequestEl("evil", sloSPEntityID)))
		assertSLORejected(t, e, e.post("SAMLRequest=", url.Values{"SAMLRequest": {forged}}))
	})
	t.Run("no certificate: the query still wins", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, "")
		assertSLOAnswered(t, e, e.post(url.Values{"SAMLRequest": {signedA}}.Encode(), url.Values{"SAMLRequest": {signedB}}), "req-a")
	})
}

func TestSLO_WithoutCertificateStaysUnverified(t *testing.T) {
	payload := b64(elXML(t, logoutRequestEl("req-7", sloSPEntityID)))
	t.Run("POST", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, "")
		assertSLOAnswered(t, e, e.post("", url.Values{"SAMLRequest": {payload}}), "req-7")
	})
	t.Run("redirect", func(t *testing.T) {
		e := newSPEnv(t, sloSPSLOURL, "")
		assertSLOAnswered(t, e, e.slo(http.MethodGet, url.Values{"SAMLRequest": {payload}}.Encode(), nil), "req-7")
	})
}

// A small deflated payload can inflate without limit; past the bound it is
// unreadable, not something to buffer.
func TestSLO_InflatedSizeIsBounded(t *testing.T) {
	var buf bytes.Buffer
	fw, _ := flate.NewWriter(&buf, flate.BestCompression)
	_, _ = fw.Write([]byte(elXML(t, logoutRequestEl("req-7", sloSPEntityID))))
	_, _ = fw.Write(bytes.Repeat([]byte(" "), 8<<20))
	_ = fw.Close()
	bomb := base64.StdEncoding.EncodeToString(buf.Bytes())
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			e := newSPEnv(t, sloSPSLOURL, "")
			assertSLORedirect(t, e, e.slo(method, url.Values{"SAMLRequest": {bomb}}.Encode(), nil), sloTestPortal+"/")
		})
	}
}

// The cause of a refusal goes to the server log, without anything the sender
// put in the message.
func TestSLOPost_RefusalIsLoggedWithoutThePayload(t *testing.T) {
	sp := newTestCert(t)
	core, logs := observer.New(zap.DebugLevel)
	for _, doc := range []string{
		elXML(t, logoutRequestEl("marker-id", "marker-issuer")),
		"<marker", "<marker:a/>", "<marker></other>",
	} {
		e := newSPEnv(t, sloSPSLOURL, sp.certPEM)
		e.h.logger = zap.New(core)
		w := e.post("", url.Values{"SAMLRequest": {b64(doc)}})
		assertSLORejected(t, e, w)
		if strings.Contains(w.Body.String(), "marker") {
			t.Fatalf("payload echoed: %s", w.Body.String())
		}
	}
	if logs.Len() != 4 {
		t.Fatalf("%d log entries, want one per refusal", logs.Len())
	}
	for _, entry := range logs.All() {
		for _, f := range entry.Context {
			text := f.String
			if err, ok := f.Interface.(error); ok {
				text += err.Error()
			}
			if strings.Contains(text, "marker") || strings.Contains(text, sp.certB64[:40]) {
				t.Fatalf("payload or certificate logged: %s", text)
			}
		}
	}
}

/* ───────────────────────── RelayState landing ─────────────────────────── */

func TestSLO_RelayStateFollowsTheRouteAppAndItsEntityID(t *testing.T) {
	const home = sloTestPortal + "/"
	own := b64(elXML(t, logoutRequestEl("req-7", sloSPEntityID)))
	for _, tc := range []struct {
		name   string
		params url.Values
		want   string
	}{
		{"entity ID differs from the app code", url.Values{"SAMLRequest": {own}, "RelayState": {sloSPBye}}, sloSPBye},
		{"Issuer of another app", url.Values{
			"SAMLRequest": {b64(elXML(t, logoutRequestEl("req-7", "https://other.example.com/metadata")))}, "RelayState": {sloSPBye}}, home},
		{"Issuer is the app code", url.Values{
			"SAMLRequest": {b64(elXML(t, logoutRequestEl("req-7", "aws")))}, "RelayState": {sloSPBye}}, home},
		{"no Issuer", url.Values{
			"SAMLRequest": {b64(`<LogoutRequest ID="req-7"/>`)}, "RelayState": {sloSPBye}}, home},
		{"foreign host", url.Values{"SAMLRequest": {own}, "RelayState": {"https://evil.example/"}}, home},
		{"other scheme", url.Values{"SAMLRequest": {own}, "RelayState": {"http://sp.example.com/bye"}}, home},
		{"no SAMLRequest", url.Values{"RelayState": {sloSPBye}}, home},
		{"undecodable SAMLRequest", url.Values{"SAMLRequest": {"!!!"}, "RelayState": {sloSPBye}}, home},
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			t.Run(tc.name+", "+method, func(t *testing.T) {
				e := newSPEnv(t, "", "")
				assertSLORedirect(t, e, e.slo(method, tc.params.Encode(), nil), tc.want)
			})
		}
	}
}

// Two registered apps: X's request sent to Y's endpoint follows neither.
func TestSLO_RelayStateIsNotSharedBetweenApps(t *testing.T) {
	e := newSLOEnv(t, sloTestIssuer, sloTestPortal, "")
	const yBye = "https://y.example.com/bye"
	e.h.appRes = codeOnlyApps(t, map[string]map[string]any{
		"x":   {"sp_entity_id": sloSPEntityID, "acs_url": sloTestACS},
		"aws": {"sp_entity_id": "https://y.example.com/metadata", "acs_url": "https://y.example.com/acs"},
	})
	for _, relay := range []string{sloSPBye, yBye} {
		w := e.slo(http.MethodGet, url.Values{
			"SAMLRequest": {b64(elXML(t, logoutRequestEl("req-7", sloSPEntityID)))}, "RelayState": {relay}}.Encode(), nil)
		if got := w.Header().Get("Location"); got != sloTestPortal+"/" {
			t.Fatalf("RelayState %q: landed on %q", relay, got)
		}
	}
}

// The scheme is bound too, whichever one is registered.
func TestSLO_RelayStateKeepsTheRegisteredScheme(t *testing.T) {
	e := newSLOEnv(t, sloTestIssuer, sloTestPortal, "")
	e.h.appRes = codeOnlyApps(t, map[string]map[string]any{
		"aws": {"sp_entity_id": sloSPEntityID, "acs_url": "http://sp.example.com/acs"}})
	w := e.slo(http.MethodGet, url.Values{
		"SAMLRequest": {b64(elXML(t, logoutRequestEl("req-7", sloSPEntityID)))}, "RelayState": {sloSPBye}}.Encode(), nil)
	assertSLORedirect(t, e, w, sloTestPortal+"/")
}

// An app with no entity ID on file never matches, not even an empty Issuer.
func TestSLO_RelayStateNeedsARegisteredEntityID(t *testing.T) {
	e := newSLOEnv(t, sloTestIssuer, sloTestPortal, "")
	e.h.appRes = codeOnlyApps(t, map[string]map[string]any{"aws": {"acs_url": sloTestACS}})
	w := e.slo(http.MethodGet, url.Values{
		"SAMLRequest": {b64(`<LogoutRequest ID="req-7"/>`)}, "RelayState": {sloSPBye}}.Encode(), nil)
	assertSLORedirect(t, e, w, sloTestPortal+"/")
}

// With a certificate on file, RelayState is followed only behind a request that
// passed authentication, and never from outside what a query signature covers.
func TestSLO_RelayStateNeedsAnAuthenticatedRequest(t *testing.T) {
	sp := newTestCert(t)
	unsigned := b64(elXML(t, logoutRequestEl("req-7", sloSPEntityID)))
	signed := b64(elXML(t, signEl(t, logoutRequestEl("req-7", sloSPEntityID), sp)))

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run("unsigned "+method, func(t *testing.T) {
			e := newSPEnv(t, "", sp.certPEM)
			assertSLORejected(t, e, e.slo(method, url.Values{"SAMLRequest": {unsigned}, "RelayState": {sloSPBye}}.Encode(), nil))
		})
	}
	t.Run("signed POST", func(t *testing.T) {
		e := newSPEnv(t, "", sp.certPEM)
		assertSLORedirect(t, e, e.post("", url.Values{"SAMLRequest": {signed}, "RelayState": {sloSPBye}}), sloSPBye)
	})
	t.Run("signed redirect", func(t *testing.T) {
		e := newSPEnv(t, "", sp.certPEM)
		assertSLORedirect(t, e, e.slo(http.MethodGet, signedRedirectQuery(t, sp.key, unsigned, sloSPBye, true), nil), sloSPBye)
	})
	t.Run("RelayState in the body beside a signed query", func(t *testing.T) {
		e := newSPEnv(t, "", sp.certPEM)
		w := e.post(signedRedirectQuery(t, sp.key, unsigned, "", false), url.Values{"RelayState": {sloSPBye}})
		assertSLORedirect(t, e, w, sloTestPortal+"/")
	})
}
