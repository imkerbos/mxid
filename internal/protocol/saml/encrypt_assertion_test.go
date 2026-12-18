package saml

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"html"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	crewjam "github.com/crewjam/saml"
)

// encrypt_assertion is the only thing that decides whether the assertion is
// encrypted. An SP certificate alone — which imported SP metadata routinely
// carries — used to switch encryption on, and an SP holding no decryption key
// (AWS IAM) then refused every login.
func TestEncryptAssertionFollowsTheSetting(t *testing.T) {
	spKey, spCert := selfSigned(t, "sp")
	spPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: spCert.Raw}))

	for _, tc := range []struct {
		name    string
		encrypt bool
	}{
		{"certificate without encryption", false},
		{"certificate with encryption", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := awsConfig()
			cfg.SPCert = spPEM
			cfg.EncryptAssertion = tc.encrypt
			idp, respXML := issueResponse(t, cfg)

			encrypted := bytes.Contains(respXML, []byte("EncryptedAssertion"))
			if encrypted != tc.encrypt {
				t.Fatalf("encrypted = %v, want %v", encrypted, tc.encrypt)
			}
			// Either way the SP that owns the certificate accepts the Response.
			sp := crewjam.ServiceProvider{
				EntityID:          cfg.SPEntityID,
				Key:               spKey,
				Certificate:       spCert,
				AcsURL:            *mustURL(t, cfg.ACSURL),
				IDPMetadata:       idp.Metadata(),
				AllowIDPInitiated: true,
			}
			if _, err := sp.ParseXMLResponse(respXML, nil, sp.AcsURL); err != nil {
				t.Fatalf("SP refused the Response: %v", crewjamPrivateErr(err))
			}
		})
	}
}

func TestSPEntityDescriptorEncryptionKeyOnlyWhenEnabled(t *testing.T) {
	c := newTestCert(t)
	for _, encrypt := range []bool{false, true} {
		ed, err := spEntityDescriptor(&SAMLConfig{ACSURL: "https://sp/acs", SPCert: c.certPEM, EncryptAssertion: encrypt})
		if err != nil {
			t.Fatal(err)
		}
		var uses []string
		for _, k := range ed.SPSSODescriptors[0].KeyDescriptors {
			uses = append(uses, k.Use)
		}
		want := []string{"signing"}
		if encrypt {
			want = append(want, "encryption")
		}
		if len(uses) != len(want) || uses[0] != want[0] || (encrypt && uses[1] != want[1]) {
			t.Fatalf("encrypt=%v: key uses = %v, want %v", encrypt, uses, want)
		}
	}
}

// issueResponse runs an IdP-initiated SSO for cfg and returns the decoded
// Response XML, as the SP's ACS would receive it.
func issueResponse(t *testing.T, cfg *SAMLConfig) (*crewjam.IdentityProvider, []byte) {
	t.Helper()
	idpKey, idpCert := selfSigned(t, "idp")
	idp, err := buildIdentityProvider(cfg, idpKey, idpCert,
		"https://idp.example.com", "https://idp.example.com/protocol/saml/aws/sso", "")
	if err != nil {
		t.Fatal(err)
	}
	httpReq := httptest.NewRequest(http.MethodGet, "https://idp.example.com/protocol/saml/aws/sso", nil)
	now := time.Now()
	req := &crewjam.IdpAuthnRequest{IDP: idp, HTTPRequest: httpReq, Now: now}
	req.ServiceProviderMetadata, err = idp.ServiceProviderProvider.GetServiceProvider(httpReq, cfg.SPEntityID)
	if err != nil {
		t.Fatal(err)
	}
	desc := &req.ServiceProviderMetadata.SPSSODescriptors[0]
	req.SPSSODescriptor = desc
	req.ACSEndpoint = &desc.AssertionConsumerServices[0]
	session := &crewjam.Session{
		ID: "s1", CreateTime: now, ExpireTime: now.Add(time.Hour), Index: "idx1",
		NameID: "alice@example.com", NameIDFormat: cfg.NameIDFormat,
		CustomAttributes: buildResponseAttributes(cfg, map[string]string{awsSessionNameAttr: "alice@example.com"}, nil, nil),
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
	return idp, respXML
}
