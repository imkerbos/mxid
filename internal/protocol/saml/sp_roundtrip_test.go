package saml

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"html"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	crewjam "github.com/crewjam/saml"
)

// The IdP's own tests prove it can produce a Response; only a real SP proves
// the signature, canonicalization and conditions survive the wire. This runs
// crewjam's ServiceProvider against the same IdP construction and response
// path the SSO handler uses, so an upgrade of the XML signing stack (crewjam,
// goxmldsig, etree) that changes what we emit fails here instead of at an SP.

func selfSigned(t *testing.T, cn string) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

var samlResponseField = regexp.MustCompile(`name="SAMLResponse" value="([^"]+)"`)

func TestSSOResponseVerifiesAtARealSP(t *testing.T) {
	const (
		spEntityID = "https://sp.example.com/saml/metadata"
		acsURL     = "https://sp.example.com/saml/acs"
	)
	idpKey, idpCert := selfSigned(t, "idp")
	spKey, spCert := selfSigned(t, "sp")

	cfg := Defaults()
	cfg.SPEntityID = spEntityID
	cfg.ACSURL = acsURL
	idp, err := buildIdentityProvider(cfg, idpKey, idpCert,
		"https://idp.example.com/protocol/saml/metadata", "https://idp.example.com/protocol/saml/sso", "")
	if err != nil {
		t.Fatal(err)
	}

	sp := crewjam.ServiceProvider{
		EntityID:    spEntityID,
		Key:         spKey,
		Certificate: spCert,
		AcsURL:      *mustURL(t, acsURL),
		IDPMetadata: idp.Metadata(),
	}

	// SP-initiated: the SP's AuthnRequest, POSTed to the IdP.
	authn, err := sp.MakeAuthenticationRequest(idp.SSOURL.String(), crewjam.HTTPPostBinding, crewjam.HTTPPostBinding)
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	doc.SetRoot(authn.Element())
	reqXML, err := doc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(reqXML)}}
	httpReq := httptest.NewRequest(http.MethodPost, idp.SSOURL.String(), strings.NewReader(form.Encode()))
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	// The handler's path: parse, validate, assert, write.
	req, err := crewjam.NewIdpAuthnRequest(idp, httpReq)
	if err != nil {
		t.Fatal(err)
	}
	if err := req.Validate(); err != nil {
		t.Fatalf("validate AuthnRequest: %v", err)
	}
	now := time.Now()
	session := &crewjam.Session{
		ID: "s1", CreateTime: now, ExpireTime: now.Add(time.Hour), Index: "idx1",
		NameID: "alice@example.com", NameIDFormat: cfg.NameIDFormat,
		CustomAttributes: attrsToCrewjam(map[string]string{"uid": "alice", "mail": "alice@example.com"}),
	}
	if err := (crewjam.DefaultAssertionMaker{}).MakeAssertion(req, session); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	if err := req.WriteResponse(w); err != nil {
		t.Fatal(err)
	}
	m := samlResponseField.FindSubmatch(w.Body.Bytes())
	if m == nil {
		t.Fatalf("no SAMLResponse in the POST form: %s", w.Body.String())
	}
	respXML, err := base64.StdEncoding.DecodeString(html.UnescapeString(string(m[1])))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("accepted", func(t *testing.T) {
		a, err := sp.ParseXMLResponse(respXML, []string{authn.ID}, sp.AcsURL)
		if err != nil {
			t.Fatalf("SP refused our Response: %v", crewjamPrivateErr(err))
		}
		if a.Subject == nil || a.Subject.NameID == nil || a.Subject.NameID.Value != "alice@example.com" {
			t.Fatalf("NameID = %+v", a.Subject)
		}
		got := map[string]string{}
		for _, st := range a.AttributeStatements {
			for _, at := range st.Attributes {
				if len(at.Values) > 0 {
					got[at.Name] = at.Values[0].Value
				}
			}
		}
		if got["uid"] != "alice" || got["mail"] != "alice@example.com" {
			t.Fatalf("attributes = %v", got)
		}
	})

	// Proves the acceptance above rests on the signature: the same Response
	// with one attribute value changed must be refused.
	t.Run("tampered", func(t *testing.T) {
		forged := bytes.Replace(respXML, []byte(">alice<"), []byte(">mallory<"), 1)
		if bytes.Equal(forged, respXML) {
			t.Fatal("tamper target not found")
		}
		if _, err := sp.ParseXMLResponse(forged, []string{authn.ID}, sp.AcsURL); err == nil {
			t.Fatal("SP accepted a tampered Response")
		}
	})

	t.Run("unsolicited", func(t *testing.T) {
		if _, err := sp.ParseXMLResponse(respXML, []string{"id-other"}, sp.AcsURL); err == nil {
			t.Fatal("SP accepted a Response to a request it never sent")
		}
	})
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// crewjamPrivateErr surfaces the reason crewjam keeps off the public error.
func crewjamPrivateErr(err error) error {
	if ire, ok := err.(*crewjam.InvalidResponseError); ok && ire.PrivateErr != nil {
		return ire.PrivateErr
	}
	return err
}
