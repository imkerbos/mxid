package app

import (
	"context"
	"errors"
	"testing"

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
