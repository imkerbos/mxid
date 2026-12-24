package app

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"go.uber.org/zap"

	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/event"
)

type oidcConfigRepo struct{ samlConfigRepo }

func (f *oidcConfigRepo) GetByID(_ context.Context, id int64) (*App, error) {
	return &App{ID: id, Protocol: ProtocolOIDC, ProtocolConfig: f.stored}, nil
}

func TestPostLogoutURIs_WritePaths(t *testing.T) {
	ctx := context.Background()
	repo := &oidcConfigRepo{samlConfigRepo{stored: []byte(`{"grant_types":["authorization_code"],"rate_limit_per_min":7}`)}}
	svc := NewService(repo, nil, event.NewBus(zap.NewNop()))

	bad := map[string]any{"post_logout_redirect_uris": []any{"javascript:alert(1)"}}
	if _, err := svc.Update(ctx, 1, &UpdateAppRequest{ProtocolConfig: bad}); !errors.Is(err, ErrBadPostLogoutURIs) {
		t.Errorf("Update: %v", err)
	}
	if err := svc.UpdateProtocolConfig(ctx, 1, bad); !errors.Is(err, ErrBadPostLogoutURIs) {
		t.Errorf("UpdateProtocolConfig: %v", err)
	}
	if err := svc.PatchProtocolConfig(ctx, 1, bad); !errors.Is(err, ErrBadPostLogoutURIs) {
		t.Errorf("PatchProtocolConfig: %v", err)
	}
	if repo.writes != 0 {
		t.Fatalf("a refused config reached storage (%d writes)", repo.writes)
	}
	if c, ok := errcode.Lookup(ErrBadPostLogoutURIs); !ok || c.HTTP != 400 || c.Num != errcode.NumInvalidInput {
		t.Errorf("code = %+v ok=%v", c, ok)
	}

	// A patch adds the key and leaves the rest; null takes it away again.
	const uri = "https://app.example.com/bye"
	if err := svc.PatchProtocolConfig(ctx, 1, map[string]any{"post_logout_redirect_uris": []any{uri}}); err != nil {
		t.Fatal(err)
	}
	var stored map[string]any
	if err := json.Unmarshal(repo.stored, &stored); err != nil {
		t.Fatal(err)
	}
	if list, _ := stored["post_logout_redirect_uris"].([]any); len(list) != 1 || list[0] != uri || stored["rate_limit_per_min"] != 7.0 {
		t.Errorf("after the patch: %v", stored)
	}
	if err := svc.PatchProtocolConfig(ctx, 1, map[string]any{"post_logout_redirect_uris": nil}); err != nil {
		t.Fatal(err)
	}
	stored = nil
	if err := json.Unmarshal(repo.stored, &stored); err != nil {
		t.Fatal(err)
	}
	if _, has := stored["post_logout_redirect_uris"]; has || stored["rate_limit_per_min"] != 7.0 {
		t.Errorf("after null: %v", stored)
	}
}
