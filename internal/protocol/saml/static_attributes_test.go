package saml

import (
	"encoding/base64"
	"errors"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	crewjam "github.com/crewjam/saml"
)

const (
	awsRoleAttr        = "https://aws.amazon.com/SAML/Attributes/Role"
	awsSessionNameAttr = "https://aws.amazon.com/SAML/Attributes/RoleSessionName"
	awsDurationAttr    = "https://aws.amazon.com/SAML/Attributes/SessionDuration"
)

// awsConfig is the configuration the console guide gives for AWS IAM
// federation, on top of the defaults the handler starts from.
func awsConfig() *SAMLConfig {
	cfg := Defaults()
	cfg.SPEntityID = "urn:amazon:webservices"
	cfg.ACSURL = "https://signin.aws.amazon.com/saml"
	cfg.RoleAttribute = awsRoleAttr
	cfg.AttributeMapping["email"] = awsSessionNameAttr
	cfg.StaticAttributes = map[string]string{awsDurationAttr: "28800"}
	return cfg
}

func TestValidateStaticAttributes(t *testing.T) {
	long := func(n int) string { return strings.Repeat("a", n) }
	cases := []struct {
		name   string
		static map[string]string
		mutate func(*SAMLConfig)
		ok     bool
	}{
		{"none", nil, nil, true},
		{"aws session duration", map[string]string{awsDurationAttr: "28800"}, nil, true},
		{"name at the limit", map[string]string{long(MaxStaticAttributeNameLen): "1"}, nil, true},
		{"value at the limit", map[string]string{"x": long(MaxStaticAttributeValueLen)}, nil, true},
		{"name over the limit", map[string]string{long(MaxStaticAttributeNameLen + 1): "1"}, nil, false},
		{"value over the limit", map[string]string{"x": long(MaxStaticAttributeValueLen + 1)}, nil, false},
		{"empty value", map[string]string{"x": ""}, nil, false},
		{"empty name", map[string]string{"": "1"}, nil, false},
		{"control character", map[string]string{"x": "a\nb"}, nil, false},
		{"surrounding space", map[string]string{"x": " 1"}, nil, false},
		{"invalid utf-8", map[string]string{"x": "\xff"}, nil, false},
		{"collides with a default mapping", map[string]string{"mail": "x"}, nil, false},
		{"collides with the default role attribute", map[string]string{"roles": "x"}, nil, false},
		{"collides with a renamed role attribute", map[string]string{awsRoleAttr: "x"}, func(c *SAMLConfig) { c.RoleAttribute = awsRoleAttr }, false},
		{"collides with the group attribute", map[string]string{"groups": "x"}, func(c *SAMLConfig) { c.GroupAttribute = "groups" }, false},
		{"groups free while groups are off", map[string]string{"groups": "x"}, nil, true},
		{"collides with tenant_code", map[string]string{"tenant_code": "x"}, nil, false},
		{"collides with username", map[string]string{"username": "x"}, nil, false},
		{"name freed by a remapped attribute", map[string]string{"mail": "x"}, func(c *SAMLConfig) { c.AttributeMapping["email"] = "email" }, true},
	}
	for _, tc := range cases {
		cfg := Defaults()
		if tc.mutate != nil {
			tc.mutate(cfg)
		}
		cfg.StaticAttributes = tc.static
		err := ValidateStaticAttributes(cfg)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", tc.name, err, tc.ok)
		}
		if err != nil && !errors.Is(err, ErrBadStaticAttributes) {
			t.Errorf("%s: err = %v, want ErrBadStaticAttributes", tc.name, err)
		}
	}

	t.Run("entry cap", func(t *testing.T) {
		cfg := Defaults()
		cfg.StaticAttributes = map[string]string{}
		for i := range MaxStaticAttributes {
			cfg.StaticAttributes["s"+strings.Repeat("x", i)] = "1"
		}
		if err := ValidateStaticAttributes(cfg); err != nil {
			t.Fatalf("%d entries: %v", MaxStaticAttributes, err)
		}
		cfg.StaticAttributes["one-more"] = "1"
		if err := ValidateStaticAttributes(cfg); !errors.Is(err, ErrBadStaticAttributes) {
			t.Fatalf("%d entries: err = %v, want ErrBadStaticAttributes", MaxStaticAttributes+1, err)
		}
	})
}

// The emitted list re-applies the save-time rules: a colliding or malformed
// entry is dropped, never sent beside the attribute it collides with.
func TestStaticAttributePairs_DropsWhatValidationWouldRefuse(t *testing.T) {
	cfg := Defaults()
	cfg.StaticAttributes = map[string]string{
		"b-ok":  "2",
		"a-ok":  "1",
		"roles": "shadow",
		"bad":   "x\ny",
	}
	got := staticAttributePairs(cfg)
	want := [][2]string{{"a-ok", "1"}, {"b-ok", "2"}}
	if len(got) != len(want) {
		t.Fatalf("pairs = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("pairs = %v, want %v (sorted, collisions and bad values dropped)", got, want)
		}
	}
}

func TestBuildResponseAttributes_AWSShape(t *testing.T) {
	roles := []string{
		"arn:aws:iam::123456789012:role/sso-admin-role,arn:aws:iam::123456789012:saml-provider/mxid",
		"arn:aws:iam::210987654321:role/sso-readonly-role,arn:aws:iam::210987654321:saml-provider/mxid",
	}
	attrs := buildResponseAttributes(awsConfig(), map[string]string{awsSessionNameAttr: "alice@example.com"}, roles, nil)

	if got := findAttr(attrs, awsRoleAttr); len(got) != 2 || got[0] != roles[0] || got[1] != roles[1] {
		t.Fatalf("Role = %v, want both ARN pairs as separate values", got)
	}
	if got := findAttr(attrs, awsSessionNameAttr); len(got) != 1 || got[0] != "alice@example.com" {
		t.Fatalf("RoleSessionName = %v", got)
	}
	if got := findAttr(attrs, awsDurationAttr); len(got) != 1 || got[0] != "28800" {
		t.Fatalf("SessionDuration = %v", got)
	}
}

// An IdP-initiated Response for AWS IAM, as the SSO handler assembles it,
// verified by a real SP configured with AWS's entity ID and ACS: the role
// attribute keeps every ARN pair as its own value under the signature.
func TestAWSIdPInitiatedResponseVerifiesAtASP(t *testing.T) {
	cfg := awsConfig()
	idpKey, idpCert := selfSigned(t, "idp")
	idp, err := buildIdentityProvider(cfg, idpKey, idpCert,
		"https://idp.example.com", "https://idp.example.com/protocol/saml/aws/sso", "")
	if err != nil {
		t.Fatal(err)
	}

	roles := []string{
		"arn:aws:iam::123456789012:role/sso-admin-role,arn:aws:iam::123456789012:saml-provider/mxid",
		"arn:aws:iam::123456789012:role/sso-readonly-role,arn:aws:iam::123456789012:saml-provider/mxid",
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
	for i := range desc.AssertionConsumerServices {
		if desc.AssertionConsumerServices[i].Binding == crewjam.HTTPPostBinding {
			req.ACSEndpoint = &desc.AssertionConsumerServices[i]
		}
	}
	if req.ACSEndpoint == nil {
		t.Fatal("no POST ACS in the SP metadata built from the config")
	}
	session := &crewjam.Session{
		ID: "s1", CreateTime: now, ExpireTime: now.Add(time.Hour), Index: "idx1",
		NameID: "alice@example.com", NameIDFormat: cfg.NameIDFormat,
		CustomAttributes: buildResponseAttributes(cfg, map[string]string{awsSessionNameAttr: "alice@example.com"}, roles, nil),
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

	spKey, spCert := selfSigned(t, "sp")
	sp := crewjam.ServiceProvider{
		EntityID:          cfg.SPEntityID,
		Key:               spKey,
		Certificate:       spCert,
		AcsURL:            *mustURL(t, cfg.ACSURL),
		IDPMetadata:       idp.Metadata(),
		AllowIDPInitiated: true,
	}
	a, err := sp.ParseXMLResponse(respXML, nil, sp.AcsURL)
	if err != nil {
		t.Fatalf("SP refused the AWS-shaped Response: %v", crewjamPrivateErr(err))
	}
	got := map[string][]string{}
	for _, st := range a.AttributeStatements {
		for _, at := range st.Attributes {
			for _, v := range at.Values {
				got[at.Name] = append(got[at.Name], v.Value)
			}
		}
	}
	if r := got[awsRoleAttr]; len(r) != 2 || r[0] != roles[0] || r[1] != roles[1] {
		t.Fatalf("Role values = %v, want %v", r, roles)
	}
	if v := got[awsSessionNameAttr]; len(v) != 1 || v[0] != "alice@example.com" {
		t.Fatalf("RoleSessionName = %v", v)
	}
	if v := got[awsDurationAttr]; len(v) != 1 || v[0] != "28800" {
		t.Fatalf("SessionDuration = %v", v)
	}
	if aud := a.Conditions.AudienceRestrictions; len(aud) == 0 || aud[0].Audience.Value != "urn:amazon:webservices" {
		t.Fatalf("Audience = %+v", aud)
	}
}
