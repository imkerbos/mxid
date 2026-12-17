package saml

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"html"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	crewjam "github.com/crewjam/saml"
	"github.com/gin-gonic/gin"
	"github.com/imkerbos/mxid/internal/protocol/resolver"
	"go.uber.org/zap"
)

func TestValidateSessionTTL(t *testing.T) {
	for _, v := range []int{0, MinSessionTTL, 28800, MaxSessionTTL} {
		if err := ValidateSessionTTL(v); err != nil {
			t.Errorf("%d: want valid, got %v", v, err)
		}
	}
	for _, v := range []int{-1, 1, MinSessionTTL - 1, MaxSessionTTL + 1} {
		if err := ValidateSessionTTL(v); err == nil {
			t.Errorf("%d: want rejected", v)
		}
	}
}

func TestSessionNotOnOrAfter(t *testing.T) {
	now := time.Date(2026, 12, 17, 8, 0, 0, 0, time.FixedZone("x", 8*3600))
	cases := []struct {
		name   string
		ttl    int
		login  time.Time
		want   time.Time
		wantOK bool
	}{
		{"ttl only", 28800, time.Time{}, now.Add(8 * time.Hour), true},
		{"login ends later → ttl", 28800, now.Add(24 * time.Hour), now.Add(8 * time.Hour), true},
		{"login ends sooner → login", 28800, now.Add(time.Hour), now.Add(time.Hour), true},
		{"0 → omitted", 0, now.Add(time.Hour), time.Time{}, false},
		{"negative → omitted", -5, now.Add(time.Hour), time.Time{}, false},
		{"above ceiling → clamped", MaxSessionTTL * 2, time.Time{}, now.Add(MaxSessionTTL * time.Second), true},
	}
	for _, tc := range cases {
		got, ok := sessionNotOnOrAfter(tc.ttl, now, tc.login)
		if ok != tc.wantOK || !got.Equal(tc.want) {
			t.Errorf("%s: got (%v,%v), want (%v,%v)", tc.name, got, ok, tc.want, tc.wantOK)
		}
		if ok && got.Location() != time.UTC {
			t.Errorf("%s: not UTC: %v", tc.name, got.Location())
		}
	}
}

// stubIdentity resolves every user id to one fixed user.
type stubIdentity struct{}

func (stubIdentity) ResolveUser(_ context.Context, id int64) (*resolver.IdentityInfo, error) {
	return &resolver.IdentityInfo{ID: id, Username: "alice", Email: "alice@example.com", TenantID: 1}, nil
}
func (stubIdentity) ResolveClaims(context.Context, int64, []string) (map[string]any, error) {
	return nil, nil
}

// emitAssertion produces a real signed Response for an IdP-initiated launch and
// returns it with a crewjam SP able to verify it. viaProcessSSO drives the full
// /sso path from a signed-in portal session whose expiry is loginExpiresAt;
// otherwise emitCrewjamResponse is called directly.
func emitAssertion(t *testing.T, cfg map[string]any, loginExpiresAt time.Time, viaProcessSSO ...bool) ([]byte, *crewjam.ServiceProvider) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	idpKey, idpCert := selfSigned(t, "idp")
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(idpKey)})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: idpCert.Raw})

	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	app := &resolver.AppConfig{ID: 9, TenantID: 1, Protocol: "saml", Code: "sp1", Status: 1, ProtocolConfig: raw}
	certs := []*resolver.CertConfig{{AppID: 9, PublicKey: string(certPEM), PrivateKey: string(keyPEM)}}
	appRes := resolver.NewAppResolver(
		func(context.Context, int64, string) (*resolver.AppConfig, error) { return app, nil },
		func(context.Context, int64) (*resolver.AppConfig, error) { return app, nil },
		func(context.Context, string) (*resolver.AppConfig, error) { return app, nil },
		func(context.Context, int64, string) (*resolver.CertConfig, error) { return certs[0], nil },
		func(context.Context, int64) ([]*resolver.CertConfig, error) { return certs, nil },
		func(context.Context) ([]*resolver.CertConfig, error) { return certs, nil },
		func(context.Context, int64) (*resolver.CertConfig, error) { return certs[0], nil },
		func(context.Context) ([]string, error) { return nil, nil },
	)
	sess := stubSessRes{sess: &resolver.SSOSession{ID: "s", UserID: 5, TenantID: 1, ExpiresAt: loginExpiresAt}}
	h := NewHandler("https://idp.example", "", appRes, stubIdentity{}, sess, nil, nil, zap.NewNop())
	samlCfg := h.parseSAMLConfig(raw)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("GET", "https://idp.example/protocol/saml/sp1/sso", nil)
	if len(viaProcessSSO) > 0 && viaProcessSSO[0] {
		c.Request.AddCookie(&http.Cookie{Name: "mxid_portal_sid", Value: "s"})
		h.processSSO(c, "sp1", "", "")
	} else {
		h.emitCrewjamResponse(c, "sp1", 9, 5, loginExpiresAt, samlCfg, "", "", "alice", nil, nil, nil)
	}

	m := samlResponseField.FindSubmatch(w.Body.Bytes())
	if m == nil {
		t.Fatalf("no SAMLResponse (status %d): %s", w.Code, w.Body.String())
	}
	respXML, err := base64.StdEncoding.DecodeString(html.UnescapeString(string(m[1])))
	if err != nil {
		t.Fatal(err)
	}

	idp, err := h.newIDP(c, "sp1", samlCfg, idpKey, idpCert)
	if err != nil {
		t.Fatal(err)
	}
	spKey, spCert := selfSigned(t, "sp")
	sp := &crewjam.ServiceProvider{
		EntityID: samlCfg.SPEntityID, Key: spKey, Certificate: spCert,
		AcsURL: *mustURL(t, samlCfg.ACSURL), IDPMetadata: idp.Metadata(), AllowIDPInitiated: true,
	}
	return respXML, sp
}

func spConfig(extra map[string]any) map[string]any {
	cfg := map[string]any{
		"sp_entity_id": "https://sp.example.com/saml/metadata",
		"acs_url":      "https://sp.example.com/saml/acs",
	}
	for k, v := range extra {
		cfg[k] = v
	}
	return cfg
}

func parsedSessionNotOnOrAfter(t *testing.T, sp *crewjam.ServiceProvider, respXML []byte) *time.Time {
	t.Helper()
	a, err := sp.ParseXMLResponse(respXML, nil, sp.AcsURL)
	if err != nil {
		t.Fatalf("SP refused the Response: %v", crewjamPrivateErr(err))
	}
	if len(a.AuthnStatements) == 0 {
		t.Fatal("no AuthnStatement")
	}
	return a.AuthnStatements[0].SessionNotOnOrAfter
}

// The default session_ttl reaches the SP inside the signed assertion, and the
// signature covers it.
func TestEmit_SessionNotOnOrAfterSignedAndVerified(t *testing.T) {
	before := time.Now()
	respXML, sp := emitAssertion(t, spConfig(nil), time.Time{})
	got := parsedSessionNotOnOrAfter(t, sp, respXML)
	if got == nil {
		t.Fatal("SessionNotOnOrAfter missing with the default session_ttl")
	}
	lo, hi := before.Add(8*time.Hour-2*time.Second), time.Now().Add(8*time.Hour+2*time.Second)
	if got.Before(lo) || got.After(hi) {
		t.Fatalf("SessionNotOnOrAfter = %v, want ≈ now+8h", got)
	}

	// Change only the attribute: the SP must refuse it.
	stamp := []byte(`SessionNotOnOrAfter="`)
	i := bytes.Index(respXML, stamp)
	if i < 0 {
		t.Fatal("attribute not found in XML")
	}
	forged := append([]byte{}, respXML...)
	j := i + len(stamp)
	forged[j] = map[byte]byte{'2': '3', '3': '2'}[forged[j]] // year 2xxx → 3xxx
	if bytes.Equal(forged, respXML) {
		t.Fatal("tamper did not change the XML")
	}
	if _, err := sp.ParseXMLResponse(forged, nil, sp.AcsURL); err == nil {
		t.Fatal("SP accepted a Response whose SessionNotOnOrAfter was altered")
	}
}

// Capped at the MXID sign-in's own expiry.
func TestEmit_SessionNotOnOrAfterCappedByLogin(t *testing.T) {
	login := time.Now().Add(30 * time.Minute).Truncate(time.Millisecond)
	respXML, sp := emitAssertion(t, spConfig(nil), login)
	got := parsedSessionNotOnOrAfter(t, sp, respXML)
	if got == nil || got.Sub(login).Abs() > time.Second {
		t.Fatalf("SessionNotOnOrAfter = %v, want login expiry %v", got, login)
	}
}

// Through the real /sso path the cap comes from the signed-in session itself.
func TestProcessSSO_SessionNotOnOrAfterFromLoginSession(t *testing.T) {
	login := time.Now().Add(20 * time.Minute).Truncate(time.Millisecond)
	respXML, sp := emitAssertion(t, spConfig(nil), login, true)
	got := parsedSessionNotOnOrAfter(t, sp, respXML)
	if got == nil || got.Sub(login).Abs() > time.Second {
		t.Fatalf("SessionNotOnOrAfter = %v, want the login session's expiry %v", got, login)
	}
}

// session_ttl 0 keeps the old behaviour: no attribute.
func TestEmit_SessionTTLZeroOmits(t *testing.T) {
	respXML, sp := emitAssertion(t, spConfig(map[string]any{"session_ttl": 0}), time.Time{})
	if got := parsedSessionNotOnOrAfter(t, sp, respXML); got != nil {
		t.Fatalf("SessionNotOnOrAfter = %v with session_ttl 0", got)
	}
	if bytes.Contains(respXML, []byte("SessionNotOnOrAfter")) {
		t.Fatal("attribute present in XML with session_ttl 0")
	}
}
