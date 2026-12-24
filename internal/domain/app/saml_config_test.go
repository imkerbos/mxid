package app

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/event"
	"github.com/imkerbos/mxid/pkg/tenantscope"
)

func TestValidateSAMLConfig_DefaultRelayState(t *testing.T) {
	shortcut := "https://d-0000000000.awsapps.com/start/#/console?account_id=111122223333&role_name=ReadOnlyAccess"
	cases := []struct {
		name     string
		protocol string
		cfg      map[string]any
		wantErr  bool
	}{
		{"valid https deep link", ProtocolSAML, map[string]any{"default_relay_state": shortcut}, false},
		{"empty clears it", ProtocolSAML, map[string]any{"default_relay_state": ""}, false},
		{"nil removes it", ProtocolSAML, map[string]any{"default_relay_state": nil}, false},
		{"absent", ProtocolSAML, map[string]any{"acs_url": "https://sp.example/acs"}, false},
		{"nil config", ProtocolSAML, nil, false},
		{"http refused", ProtocolSAML, map[string]any{"default_relay_state": "http://sp.example/"}, true},
		{"javascript refused", ProtocolSAML, map[string]any{"default_relay_state": "javascript:alert(1)"}, true},
		{"non-string refused", ProtocolSAML, map[string]any{"default_relay_state": 42.0}, true},
		{"other protocols not checked", ProtocolOIDC, map[string]any{"default_relay_state": "javascript:alert(1)"}, false},
	}
	for _, tc := range cases {
		err := validateSAMLConfig(tc.protocol, tc.cfg)
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: err = %v, wantErr %v", tc.name, err, tc.wantErr)
		}
		if err != nil && !errors.Is(err, ErrBadSAMLRelayState) {
			t.Errorf("%s: err = %v, want ErrBadSAMLRelayState", tc.name, err)
		}
	}
}

// The refusal maps to its own localized code, so the console shows the
// translated sentence instead of the English one.
func TestBadSAMLRelayStateMapsToLocalizedCode(t *testing.T) {
	code, ok := errcode.Lookup(ErrBadSAMLRelayState)
	if !ok || code.HTTP != 400 || code.Num != errcode.NumSAMLRelayStateInvalid {
		t.Fatalf("mapped to %+v (ok=%v), want 400/%d", code, ok, errcode.NumSAMLRelayStateInvalid)
	}
}

// samlConfigRepo is a SAML app for the write paths that refuse before touching
// storage; a write that does reach storage is recorded so a test can see it.
type samlConfigRepo struct {
	Repository
	stored []byte
	writes int
}

func (f *samlConfigRepo) GetByID(_ context.Context, id int64) (*App, error) {
	return &App{ID: id, Protocol: ProtocolSAML, ProtocolConfig: f.stored}, nil
}

func (f *samlConfigRepo) UpdateProtocolConfig(_ context.Context, _ int64, config []byte) error {
	f.stored = config
	f.writes++
	return nil
}

func (f *samlConfigRepo) Update(context.Context, *App) error {
	f.writes++
	return nil
}

// Every write path refuses a bad default_relay_state before storing it:
// Update, the replace-PUT and the merge-PATCH of protocol_config.
func TestSAMLRelayState_RefusedOnEveryWritePath(t *testing.T) {
	bad := map[string]any{"default_relay_state": "javascript:alert(1)"}
	ctx := context.Background()

	repo := &samlConfigRepo{stored: []byte(`{"acs_url":"https://sp.example/acs"}`)}
	svc := NewService(repo, nil, event.NewBus(zap.NewNop()))

	if _, err := svc.Update(ctx, 1, &UpdateAppRequest{ProtocolConfig: bad}); !errors.Is(err, ErrBadSAMLRelayState) {
		t.Errorf("Update: err = %v, want ErrBadSAMLRelayState", err)
	}
	if err := svc.UpdateProtocolConfig(ctx, 1, bad); !errors.Is(err, ErrBadSAMLRelayState) {
		t.Errorf("UpdateProtocolConfig: err = %v, want ErrBadSAMLRelayState", err)
	}
	if err := svc.PatchProtocolConfig(ctx, 1, bad); !errors.Is(err, ErrBadSAMLRelayState) {
		t.Errorf("PatchProtocolConfig: err = %v, want ErrBadSAMLRelayState", err)
	}
	if repo.writes != 0 {
		t.Fatalf("a refused config reached storage (%d writes)", repo.writes)
	}

	good := "https://d-0000000000.awsapps.com/start/#/console?account_id=111122223333&role_name=ReadOnlyAccess"
	if err := svc.PatchProtocolConfig(ctx, 1, map[string]any{"default_relay_state": good}); err != nil {
		t.Fatalf("valid PatchProtocolConfig: %v", err)
	}
	cfg, err := svc.GetProtocolConfig(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if cfg["default_relay_state"] != good || cfg["acs_url"] != "https://sp.example/acs" {
		t.Fatalf("stored config = %v", cfg)
	}
}

func TestSAMLRelayState_RefusedOnCreate(t *testing.T) {
	svc := newCreateService(t, newAppChildGuardDB(t))
	ctx := tenantscope.WithTenant(context.Background(), 100)
	req := &CreateAppRequest{
		Name: "AWS", Code: "aws-bad", Protocol: ProtocolSAML,
		ProtocolConfig: map[string]any{"acs_url": "https://sp.example/acs", "default_relay_state": "http://sp.example/"},
	}
	if _, err := svc.Create(ctx, 100, req); !errors.Is(err, ErrBadSAMLRelayState) {
		t.Fatalf("Create: err = %v, want ErrBadSAMLRelayState", err)
	}
	req.Code = "aws-good"
	req.ProtocolConfig["default_relay_state"] = "https://sp.example/landing"
	if _, err := svc.Create(ctx, 100, req); err != nil {
		t.Fatalf("valid Create: %v", err)
	}
}

func TestValidateSAMLConfig_SessionTTL(t *testing.T) {
	ok := []any{0.0, 300.0, 28800.0, 7776000.0, nil}
	for _, v := range ok {
		if err := validateSAMLConfig(ProtocolSAML, map[string]any{"session_ttl": v}); err != nil {
			t.Errorf("%v: want valid, got %v", v, err)
		}
	}
	bad := []any{-1.0, 1.0, 299.0, 7776001.0, 1e18, 300.5, "28800", true}
	for _, v := range bad {
		err := validateSAMLConfig(ProtocolSAML, map[string]any{"session_ttl": v})
		if !errors.Is(err, ErrBadSAMLSessionTTL) {
			t.Errorf("%v: err = %v, want ErrBadSAMLSessionTTL", v, err)
		}
	}
	if err := validateSAMLConfig(ProtocolOIDC, map[string]any{"session_ttl": -1.0}); err != nil {
		t.Errorf("non-SAML app checked: %v", err)
	}
	code, found := errcode.Lookup(ErrBadSAMLSessionTTL)
	if !found || code.HTTP != 400 || code.Num != errcode.NumSAMLSessionTTLInvalid {
		t.Fatalf("mapped to %+v (found=%v)", code, found)
	}
}

func TestSAMLSessionTTL_RefusedOnPatch(t *testing.T) {
	repo := &samlConfigRepo{stored: []byte(`{"acs_url":"https://sp.example/acs"}`)}
	svc := NewService(repo, nil, event.NewBus(zap.NewNop()))
	if err := svc.PatchProtocolConfig(context.Background(), 1, map[string]any{"session_ttl": 60.0}); !errors.Is(err, ErrBadSAMLSessionTTL) {
		t.Fatalf("err = %v, want ErrBadSAMLSessionTTL", err)
	}
	if repo.writes != 0 {
		t.Fatal("refused session_ttl reached storage")
	}
}

func TestValidateSAMLConfig_StaticAttributes(t *testing.T) {
	duration := "https://aws.amazon.com/SAML/Attributes/SessionDuration"
	awsRole := "https://aws.amazon.com/SAML/Attributes/Role"
	cases := []struct {
		name    string
		cfg     map[string]any
		wantErr bool
	}{
		{"aws session duration", map[string]any{"static_attributes": map[string]any{duration: "28800"}}, false},
		{"nil removes it", map[string]any{"static_attributes": nil}, false},
		{"empty object", map[string]any{"static_attributes": map[string]any{}}, false},
		{"not an object", map[string]any{"static_attributes": "x=1"}, true},
		{"non-string value", map[string]any{"static_attributes": map[string]any{duration: 28800.0}}, true},
		{"collides with a default mapping", map[string]any{"static_attributes": map[string]any{"mail": "x"}}, true},
		{"collides with the role attribute named in the same config", map[string]any{
			"role_attribute": awsRole, "static_attributes": map[string]any{awsRole: "x"},
		}, true},
		{"name freed by the mapping in the same config", map[string]any{
			"attribute_mapping": map[string]any{"email": "email"}, "static_attributes": map[string]any{"mail": "x"},
		}, false},
		{"malformed mapping is a static_attributes refusal only when both are present", map[string]any{
			"attribute_mapping": "oops", "static_attributes": map[string]any{"x": "1"},
		}, true},
		{"malformed mapping alone is not checked here", map[string]any{"attribute_mapping": "oops"}, false},
	}
	for _, tc := range cases {
		err := validateSAMLConfig(ProtocolSAML, tc.cfg)
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: err = %v, wantErr %v", tc.name, err, tc.wantErr)
		}
		if err != nil && !errors.Is(err, ErrBadSAMLStaticAttributes) {
			t.Errorf("%s: err = %v, want ErrBadSAMLStaticAttributes", tc.name, err)
		}
	}
	code, ok := errcode.Lookup(ErrBadSAMLStaticAttributes)
	if !ok || code.HTTP != 400 || code.Num != errcode.NumSAMLStaticAttributesInvalid {
		t.Fatalf("mapped to %+v (ok=%v), want 400/%d", code, ok, errcode.NumSAMLStaticAttributesInvalid)
	}
}

// A PATCH that only renames the role attribute is checked against the static
// attributes already stored: the merged config is what the handler will read.
func TestSAMLStaticAttributes_PatchCheckedAgainstStoredConfig(t *testing.T) {
	ctx := context.Background()
	repo := &samlConfigRepo{stored: []byte(`{"acs_url":"https://sp.example/acs","static_attributes":{"Role":"x"}}`)}
	svc := NewService(repo, nil, event.NewBus(zap.NewNop()))

	if err := svc.PatchProtocolConfig(ctx, 1, map[string]any{"role_attribute": "Role"}); !errors.Is(err, ErrBadSAMLStaticAttributes) {
		t.Fatalf("PatchProtocolConfig: err = %v, want ErrBadSAMLStaticAttributes", err)
	}
	if err := svc.UpdateProtocolConfig(ctx, 1, map[string]any{"static_attributes": map[string]any{"mail": "x"}}); !errors.Is(err, ErrBadSAMLStaticAttributes) {
		t.Fatalf("UpdateProtocolConfig: err = %v, want ErrBadSAMLStaticAttributes", err)
	}
	if repo.writes != 0 {
		t.Fatalf("a refused config reached storage (%d writes)", repo.writes)
	}
	if err := svc.PatchProtocolConfig(ctx, 1, map[string]any{"role_attribute": "https://aws.amazon.com/SAML/Attributes/Role"}); err != nil {
		t.Fatalf("non-colliding PatchProtocolConfig: %v", err)
	}
}

func TestValidateSAMLConfig_EncryptNeedsCert(t *testing.T) {
	cases := []struct {
		name string
		cfg  map[string]any
		want error
	}{
		{"encryption off, no cert", map[string]any{"encrypt_assertion": false}, nil},
		{"encryption on with a cert", map[string]any{"encrypt_assertion": true, "sp_cert": spCertPEM(t)}, nil},
		{"encryption on, no cert", map[string]any{"encrypt_assertion": true}, ErrSAMLEncryptNeedsCert},
		{"encryption on, blank cert", map[string]any{"encrypt_assertion": true, "sp_cert": "  \n"}, ErrSAMLEncryptNeedsCert},
		{"encryption on, cert removed", map[string]any{"encrypt_assertion": true, "sp_cert": nil}, ErrSAMLEncryptNeedsCert},
		{"encryption on, key cannot encrypt", map[string]any{"encrypt_assertion": true, "sp_cert": ed25519CertPEM(t)}, ErrSAMLEncryptNeedsRSA},
		{"encryption off, key cannot encrypt", map[string]any{"encrypt_assertion": false, "sp_cert": ed25519CertPEM(t)}, nil},
	}
	for _, tc := range cases {
		if err := validateSAMLConfig(ProtocolSAML, tc.cfg); !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
	if err := validateSAMLConfig(ProtocolOIDC, map[string]any{"encrypt_assertion": true}); err != nil {
		t.Errorf("non-SAML config checked: %v", err)
	}
	c, ok := errcode.Lookup(ErrSAMLEncryptNeedsCert)
	if !ok || c.Num != errcode.NumSAMLEncryptNeedsCert || c.HTTP != 400 {
		t.Fatalf("code = %+v ok=%v", c, ok)
	}
}

// The rule is checked on the config as it will be stored: clearing sp_cert
// while encryption is on is refused, as is turning encryption on without one.
func TestSAMLEncryptNeedsCert_CheckedAgainstStoredConfig(t *testing.T) {
	ctx := context.Background()
	stored, err := json.Marshal(map[string]any{"acs_url": "https://sp.example/acs", "encrypt_assertion": true, "sp_cert": spCertPEM(t)})
	if err != nil {
		t.Fatal(err)
	}
	repo := &samlConfigRepo{stored: stored}
	svc := NewService(repo, nil, event.NewBus(zap.NewNop()))
	if err := svc.PatchProtocolConfig(ctx, 1, map[string]any{"sp_cert": nil}); !errors.Is(err, ErrSAMLEncryptNeedsCert) {
		t.Fatalf("clearing sp_cert: err = %v, want ErrSAMLEncryptNeedsCert", err)
	}
	if repo.writes != 0 {
		t.Fatal("a refused config reached storage")
	}
	if err := svc.PatchProtocolConfig(ctx, 1, map[string]any{"sp_cert": nil, "encrypt_assertion": false}); err != nil {
		t.Fatalf("clearing both: %v", err)
	}
	if err := svc.PatchProtocolConfig(ctx, 1, map[string]any{"encrypt_assertion": true}); !errors.Is(err, ErrSAMLEncryptNeedsCert) {
		t.Fatalf("enabling without a cert: err = %v, want ErrSAMLEncryptNeedsCert", err)
	}
}

// spCertPEM returns a throwaway self-signed certificate with an RSA key.
func spCertPEM(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return selfSignedPEM(t, key)
}

func ed25519CertPEM(t *testing.T) string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return selfSignedPEM(t, key)
}

func selfSignedPEM(t *testing.T, key crypto.Signer) string {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestValidateSAMLConfig_SPCert(t *testing.T) {
	good := spCertPEM(t)
	block, _ := pem.Decode([]byte(good))
	for _, tc := range []struct {
		name string
		cert any
		want error
	}{
		{"certificate", good, nil},
		// The handlers read this form too, so a saved one has to stay editable.
		{"certificate body without PEM armor", base64.StdEncoding.EncodeToString(block.Bytes), nil},
		{"empty", "", nil},
		{"null", nil, nil},
		{"array", []any{good}, ErrBadSAMLSPCert},
		{"object", map[string]any{"pem": good}, ErrBadSAMLSPCert},
		{"number", 7.0, ErrBadSAMLSPCert},
		{"bool", false, ErrBadSAMLSPCert},
		{"blank", " \n", ErrBadSAMLSPCert},
		{"text", "not a certificate", ErrBadSAMLSPCert},
		{"base64 of something else", "bm90IGEgY2VydA==", ErrBadSAMLSPCert},
		{"PEM of something else", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")})), ErrBadSAMLSPCert},
		{"truncated PEM", good[:len(good)/2], ErrBadSAMLSPCert},
	} {
		if err := validateSAMLConfig(ProtocolSAML, map[string]any{"sp_cert": tc.cert}); !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
	// The same with encryption on, where a non-string used to read as "none".
	if err := validateSAMLConfig(ProtocolSAML, map[string]any{"encrypt_assertion": true, "sp_cert": []any{good}}); !errors.Is(err, ErrBadSAMLSPCert) {
		t.Errorf("encryption on, array: err = %v", err)
	}
	if err := validateSAMLConfig(ProtocolSAML, map[string]any{}); err != nil {
		t.Errorf("absent: %v", err)
	}
	if err := validateSAMLConfig(ProtocolOIDC, map[string]any{"sp_cert": 7.0}); err != nil {
		t.Errorf("non-SAML config checked: %v", err)
	}
	if c, ok := errcode.Lookup(ErrBadSAMLSPCert); !ok || c.HTTP != 400 || c.Num != errcode.NumInvalidInput {
		t.Errorf("code = %+v ok=%v", c, ok)
	}
}

func TestSAMLSPCert_RefusedOnEveryWritePath(t *testing.T) {
	bad := map[string]any{"sp_cert": []any{"x"}}
	ctx := context.Background()
	repo := &samlConfigRepo{stored: []byte(`{"acs_url":"https://sp.example/acs"}`)}
	svc := NewService(repo, nil, event.NewBus(zap.NewNop()))
	if _, err := svc.Update(ctx, 1, &UpdateAppRequest{ProtocolConfig: bad}); !errors.Is(err, ErrBadSAMLSPCert) {
		t.Errorf("Update: %v", err)
	}
	if err := svc.UpdateProtocolConfig(ctx, 1, bad); !errors.Is(err, ErrBadSAMLSPCert) {
		t.Errorf("UpdateProtocolConfig: %v", err)
	}
	if err := svc.PatchProtocolConfig(ctx, 1, bad); !errors.Is(err, ErrBadSAMLSPCert) {
		t.Errorf("PatchProtocolConfig: %v", err)
	}
	if repo.writes != 0 {
		t.Fatalf("a refused config reached storage (%d writes)", repo.writes)
	}
}

func TestValidateSAMLConfig_EncryptAssertionIsABoolean(t *testing.T) {
	cert := spCertPEM(t)
	for _, v := range []any{"true", "false", "", 1.0, 0.0, []any{true}, map[string]any{}} {
		cfg := map[string]any{"encrypt_assertion": v, "sp_cert": cert}
		if err := validateSAMLConfig(ProtocolSAML, cfg); !errors.Is(err, ErrBadSAMLEncryptAssertion) {
			t.Errorf("%#v: err = %v, want ErrBadSAMLEncryptAssertion", v, err)
		}
	}
	for _, v := range []any{true, false, nil} {
		if err := validateSAMLConfig(ProtocolSAML, map[string]any{"encrypt_assertion": v, "sp_cert": cert}); err != nil {
			t.Errorf("%#v refused: %v", v, err)
		}
	}
	for _, err := range []error{ErrBadSAMLEncryptAssertion, ErrSAMLEncryptNeedsRSA} {
		if c, ok := errcode.Lookup(err); !ok || c.HTTP != 400 || c.Num != errcode.NumInvalidInput {
			t.Errorf("%v: code = %+v ok=%v", err, c, ok)
		}
	}
}
