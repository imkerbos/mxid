package app

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func cfgOf(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestValidateOIDCResourceConfig(t *testing.T) {
	var gotTenant int64
	var gotIDs []string
	validator := func(_ context.Context, tenantID int64, ids []string) error {
		gotTenant, gotIDs = tenantID, ids
		for _, id := range ids {
			if id != "1" {
				return ErrAllowlistRejected
			}
		}
		return nil
	}
	cases := []struct {
		name     string
		protocol string
		cfg      string
		want     error
	}{
		{"legacy config", ProtocolOIDC, `{"access_token_lifetime":3600}`, nil},
		{"full", ProtocolOIDC, `{"resource_server_ids":["1"],"jwt_access_token":true,"resource_access_token_lifetime":300}`, nil},
		// An opaque resource token is unusable: introspection only answers a
		// client named in aud, and aud is the resource.
		{"allowlist without jwt", ProtocolOIDC, `{"resource_server_ids":["1"]}`, ErrResourceNeedsJWT},
		{"allowlist with jwt false", ProtocolOIDC, `{"resource_server_ids":["1"],"jwt_access_token":false}`, ErrResourceNeedsJWT},
		{"empty allowlist, jwt off", ProtocolOIDC, `{"resource_server_ids":[],"jwt_access_token":false}`, nil},
		{"lifetime zero", ProtocolOIDC, `{"resource_access_token_lifetime":0}`, nil},
		{"lifetime too long", ProtocolOIDC, `{"resource_access_token_lifetime":3600}`, ErrBadResourceLifetime},
		{"lifetime too short", ProtocolOIDC, `{"resource_access_token_lifetime":30}`, ErrBadResourceLifetime},
		{"lifetime fractional", ProtocolOIDC, `{"resource_access_token_lifetime":120.5}`, ErrBadResourceLifetime},
		{"lifetime string", ProtocolOIDC, `{"resource_access_token_lifetime":"300"}`, ErrBadResourceLifetime},
		{"jwt flag string", ProtocolOIDC, `{"jwt_access_token":"true"}`, ErrBadJWTAccessToken},
		{"allowlist not a list", ProtocolOIDC, `{"resource_server_ids":"1"}`, ErrBadResourceAllowlist},
		{"allowlist number ids", ProtocolOIDC, `{"resource_server_ids":[1]}`, ErrBadResourceAllowlist},
		{"allowlist unknown id", ProtocolOIDC, `{"resource_server_ids":["2"],"jwt_access_token":true}`, ErrBadResourceAllowlist},
		{"mapper token_use", ProtocolOIDC, `{"claim_mappers":[{"claim":"token_use","source":"user.username"}]}`, ErrReservedClaimName},
		{"mapper azp", ProtocolOIDC, `{"claim_mappers":[{"claim":"azp","source":"user.username"}]}`, ErrReservedClaimName},
		{"mapper ordinary", ProtocolOIDC, `{"claim_mappers":[{"claim":"department","source":"user.username"}]}`, nil},
		{"saml ignored", "saml", `{"resource_server_ids":"junk"}`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &Service{allowlistValidator: validator}
			err := s.validateOIDCResourceConfig(context.Background(), tc.protocol, 10, cfgOf(t, tc.cfg))
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}

	s := &Service{allowlistValidator: validator}
	if err := s.validateOIDCResourceConfig(context.Background(), ProtocolOIDC, 0, cfgOf(t, `{"resource_server_ids":["1"],"jwt_access_token":true}`)); err != nil {
		t.Fatal(err)
	}
	if gotTenant != 0 || len(gotIDs) != 1 {
		t.Fatalf("validator got tenant %d ids %v; the app's tenant must be passed through", gotTenant, gotIDs)
	}

	big := make([]string, maxResourceAllowlist+1)
	for i := range big {
		big[i] = "1"
	}
	raw, _ := json.Marshal(map[string]any{"resource_server_ids": big, "jwt_access_token": true})
	if err := s.validateOIDCResourceConfig(context.Background(), ProtocolOIDC, 10, cfgOf(t, string(raw))); !errors.Is(err, ErrBadResourceAllowlist) {
		t.Fatalf("oversized allowlist = %v", err)
	}
}

// Without the registry wired, a non-empty allowlist cannot be checked and is
// refused; an empty one is fine. A registry error is not reported as a bad
// allowlist (that would tell the admin to fix their input).
func TestValidateOIDCResourceConfig_FailsClosed(t *testing.T) {
	ctx := context.Background()
	s := &Service{}
	if err := s.validateOIDCResourceConfig(ctx, ProtocolOIDC, 10, cfgOf(t, `{"resource_server_ids":["1"],"jwt_access_token":true}`)); !errors.Is(err, ErrBadResourceAllowlist) {
		t.Fatalf("unwired = %v", err)
	}
	if err := s.validateOIDCResourceConfig(ctx, ProtocolOIDC, 10, cfgOf(t, `{"resource_server_ids":[]}`)); err != nil {
		t.Fatalf("empty unwired = %v", err)
	}
	s.allowlistValidator = func(context.Context, int64, []string) error { return errors.New("db down") }
	err := s.validateOIDCResourceConfig(ctx, ProtocolOIDC, 10, cfgOf(t, `{"resource_server_ids":["1"],"jwt_access_token":true}`))
	if err == nil || errors.Is(err, ErrBadResourceAllowlist) {
		t.Fatalf("registry failure = %v, want an internal error", err)
	}
}
