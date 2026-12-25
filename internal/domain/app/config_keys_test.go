package app

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/event"
	"github.com/imkerbos/mxid/pkg/tenantscope"
)

// protocolRepo is samlConfigRepo for an app of any protocol.
type protocolRepo struct {
	samlConfigRepo
	protocol string
}

func (r *protocolRepo) GetByID(ctx context.Context, id int64) (*App, error) {
	a, err := r.samlConfigRepo.GetByID(ctx, id)
	a.Protocol = r.protocol
	return a, err
}

// The rule is only as good as the list it goes by.
func TestConfigKeysAreTheOnesTheHandlersRead(t *testing.T) {
	for protocol, want := range map[string][]string{
		ProtocolSAML: {"encrypt_assertion", "sp_cert", "sign_assertions", "session_ttl"},
		ProtocolCAS:  {"service_urls", "proxy_enabled", "renew_enabled"},
		ProtocolOIDC: {"pkce_required", "post_logout_redirect_uris", "token_exchange_enabled", "backchannel_logout_uri"},
	} {
		for _, key := range want {
			if !slices.Contains(configKeys[protocol], key) {
				t.Errorf("%s: %q missing from %v", protocol, key, configKeys[protocol])
			}
		}
	}
}

func TestMisspelledConfigKey_RefusedOnEveryWritePath(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		protocol, key, known string
		value                any
	}{
		{ProtocolSAML, "Encrypt_Assertion", "encrypt_assertion", true},
		{ProtocolSAML, "SP_CERT", "sp_cert", "junk"},
		// encoding/json folds this letter to an s.
		{ProtocolSAML, "\u017fp_cert", "sp_cert", "junk"},
		{ProtocolOIDC, "POST_LOGOUT_REDIRECT_URIS", "post_logout_redirect_uris", []any{"javascript:x"}},
		{ProtocolCAS, "Service_URLs", "service_urls", []any{"https://app.example.com/"}},
	} {
		t.Run(tc.protocol+" "+tc.key, func(t *testing.T) {
			repo := &protocolRepo{samlConfigRepo{stored: []byte(`{}`)}, tc.protocol}
			svc := NewService(repo, nil, event.NewBus(zap.NewNop()))
			bad := map[string]any{tc.key: tc.value}
			_, updateErr := svc.Update(ctx, 1, &UpdateAppRequest{ProtocolConfig: bad})
			_, createErr := newCreateService(t, newAppChildGuardDB(t)).Create(tenantscope.WithTenant(ctx, 100), 100,
				&CreateAppRequest{Name: "x", Code: "x", Protocol: tc.protocol, ProtocolConfig: bad})
			for path, err := range map[string]error{
				"create": createErr, "update": updateErr,
				"put": svc.UpdateProtocolConfig(ctx, 1, bad), "patch": svc.PatchProtocolConfig(ctx, 1, bad),
			} {
				if !errors.Is(err, ErrMisspelledConfigKey) || !strings.Contains(err.Error(), tc.known) {
					t.Errorf("%s: err = %v, want ErrMisspelledConfigKey naming %q", path, err, tc.known)
				}
			}
			if repo.writes != 0 {
				t.Fatalf("a refused config reached storage (%d writes)", repo.writes)
			}
		})
	}
	if c, ok := errcode.Lookup(ErrMisspelledConfigKey); !ok || c.HTTP != 400 || c.Num != errcode.NumInvalidInput {
		t.Errorf("code = %+v ok=%v", c, ok)
	}
}

// The rule is about case and nothing else: keys no handler reads are stored as
// before, whatever they look like.
func TestConfigKeys_OtherKeysAreLeftAlone(t *testing.T) {
	for protocol, cfg := range map[string]map[string]any{
		ProtocolSAML: {"encrypt_assertion": false, "encryptAssertion": true, "MyNote": 1.0, "pkce_Required": true},
		ProtocolOIDC: {"pkce_required": true, "access_token_lifetime": 3600.0, "Access_Token_Lifetime": 1.0},
		ProtocolForm: {"Login_URL": "https://app.example.com/"},
	} {
		if err := validateConfigKeys(protocol, cfg); err != nil {
			t.Errorf("%s: %v", protocol, err)
		}
	}
}

// A config stored before this rule can be read, and repaired by removing the key.
func TestMisspelledConfigKey_StoredOneIsReadableAndRemovable(t *testing.T) {
	ctx := context.Background()
	repo := &samlConfigRepo{stored: []byte(`{"acs_url":"https://sp.example/acs","Encrypt_Assertion":true}`)}
	svc := NewService(repo, nil, event.NewBus(zap.NewNop()))
	cfg, err := svc.GetProtocolConfig(ctx, 1)
	if err != nil || cfg["Encrypt_Assertion"] != true {
		t.Fatalf("read = %v, %v", cfg, err)
	}
	if err := svc.PatchProtocolConfig(ctx, 1, map[string]any{"session_ttl": 3600.0}); !errors.Is(err, ErrMisspelledConfigKey) {
		t.Fatalf("saving around it: %v", err)
	}
	if err := svc.PatchProtocolConfig(ctx, 1, map[string]any{"Encrypt_Assertion": nil}); err != nil {
		t.Fatalf("removing it: %v", err)
	}
	if cfg, _ := svc.GetProtocolConfig(ctx, 1); len(cfg) != 1 {
		t.Fatalf("left with %v", cfg)
	}
}
