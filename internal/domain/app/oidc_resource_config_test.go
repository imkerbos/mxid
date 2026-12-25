package app

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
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

// logoutURIs is a config with n addresses of the given length.
func logoutURIs(n, length int) string {
	uri := "https://app.example.com/"
	uri += strings.Repeat("a", length-len(uri))
	return `{"post_logout_redirect_uris":["` + strings.Repeat(uri+`","`, n-1) + uri + `"]}`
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

		// Extra logout landing addresses.
		{"logout uris", ProtocolOIDC, `{"post_logout_redirect_uris":["https://app.example.com/bye?x=1","http://localhost:3000/"]}`, nil},
		{"logout uris empty", ProtocolOIDC, `{"post_logout_redirect_uris":[]}`, nil},
		{"logout uris null", ProtocolOIDC, `{"post_logout_redirect_uris":null}`, nil},
		{"logout uris at the limit", ProtocolOIDC, logoutURIs(20, 512), nil},
		{"logout uris too many", ProtocolOIDC, logoutURIs(21, 40), ErrBadPostLogoutURIs},
		{"logout uris too long", ProtocolOIDC, logoutURIs(1, 513), ErrBadPostLogoutURIs},
		{"logout uris not a list", ProtocolOIDC, `{"post_logout_redirect_uris":"https://app.example.com/"}`, ErrBadPostLogoutURIs},
		{"logout uris number", ProtocolOIDC, `{"post_logout_redirect_uris":[1]}`, ErrBadPostLogoutURIs},
		{"logout uris second bad", ProtocolOIDC, `{"post_logout_redirect_uris":["https://app.example.com/","/bye"]}`, ErrBadPostLogoutURIs},
		{"logout uris empty string", ProtocolOIDC, `{"post_logout_redirect_uris":[""]}`, ErrBadPostLogoutURIs},
		{"logout uris script", ProtocolOIDC, `{"post_logout_redirect_uris":["javascript:alert(1)"]}`, ErrBadPostLogoutURIs},
		{"logout uris custom scheme", ProtocolOIDC, `{"post_logout_redirect_uris":["myapp://bye"]}`, ErrBadPostLogoutURIs},
		{"logout uris no host", ProtocolOIDC, `{"post_logout_redirect_uris":["https:///bye"]}`, ErrBadPostLogoutURIs},
		{"logout uris scheme-relative", ProtocolOIDC, `{"post_logout_redirect_uris":["//app.example.com/"]}`, ErrBadPostLogoutURIs},
		{"logout uris userinfo", ProtocolOIDC, `{"post_logout_redirect_uris":["https://app.example.com@example.org/"]}`, ErrBadPostLogoutURIs},
		{"logout uris fragment", ProtocolOIDC, `{"post_logout_redirect_uris":["https://app.example.com/#x"]}`, ErrBadPostLogoutURIs},

		// Token exchange.
		{"exchange full", ProtocolOIDC, `{"token_exchange_enabled":true,"token_endpoint_auth_method":"client_secret_basic","resource_server_ids":["1"],"jwt_access_token":true,"exchange_subject_resource_ids":["1"]}`, nil},
		{"exchange off with subjects", ProtocolOIDC, `{"token_exchange_enabled":false,"exchange_subject_resource_ids":["1"]}`, nil},
		{"exchange flag string", ProtocolOIDC, `{"token_exchange_enabled":"true"}`, ErrBadTokenExchange},
		{"exchange with post auth", ProtocolOIDC, `{"token_exchange_enabled":true,"token_endpoint_auth_method":"client_secret_post","resource_server_ids":["1"],"jwt_access_token":true,"exchange_subject_resource_ids":["1"]}`, ErrTokenExchangeNeeds},
		{"exchange with default auth", ProtocolOIDC, `{"token_exchange_enabled":true,"resource_server_ids":["1"],"jwt_access_token":true,"exchange_subject_resource_ids":["1"]}`, ErrTokenExchangeNeeds},
		{"exchange without targets", ProtocolOIDC, `{"token_exchange_enabled":true,"token_endpoint_auth_method":"client_secret_basic","exchange_subject_resource_ids":["1"]}`, ErrTokenExchangeNeeds},
		{"exchange without subjects", ProtocolOIDC, `{"token_exchange_enabled":true,"token_endpoint_auth_method":"client_secret_basic","resource_server_ids":["1"],"jwt_access_token":true}`, ErrTokenExchangeNeeds},
		{"exchange empty subjects", ProtocolOIDC, `{"token_exchange_enabled":true,"token_endpoint_auth_method":"client_secret_basic","resource_server_ids":["1"],"jwt_access_token":true,"exchange_subject_resource_ids":[]}`, ErrTokenExchangeNeeds},
		{"subjects unknown id", ProtocolOIDC, `{"exchange_subject_resource_ids":["2"]}`, ErrBadExchangeSubjects},
		{"subjects not a list", ProtocolOIDC, `{"exchange_subject_resource_ids":"1"}`, ErrBadExchangeSubjects},
		{"subjects number ids", ProtocolOIDC, `{"exchange_subject_resource_ids":[1]}`, ErrBadExchangeSubjects},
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
	raw, _ = json.Marshal(map[string]any{"exchange_subject_resource_ids": big})
	if err := s.validateOIDCResourceConfig(context.Background(), ProtocolOIDC, 10, cfgOf(t, string(raw))); !errors.Is(err, ErrBadExchangeSubjects) {
		t.Fatalf("oversized subject list = %v", err)
	}
	// The subject list is checked against the app's own tenant too.
	gotTenant, gotIDs = -1, nil
	if err := s.validateOIDCResourceConfig(context.Background(), ProtocolOIDC, 10, cfgOf(t, `{"exchange_subject_resource_ids":["1"]}`)); err != nil {
		t.Fatal(err)
	}
	if gotTenant != 10 || len(gotIDs) != 1 {
		t.Fatalf("subject validator got tenant %d ids %v", gotTenant, gotIDs)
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
	if err := s.validateOIDCResourceConfig(ctx, ProtocolOIDC, 10, cfgOf(t, `{"exchange_subject_resource_ids":["1"]}`)); !errors.Is(err, ErrBadExchangeSubjects) {
		t.Fatalf("unwired subjects = %v", err)
	}
	s.allowlistValidator = func(context.Context, int64, []string) error { return errors.New("db down") }
	err := s.validateOIDCResourceConfig(ctx, ProtocolOIDC, 10, cfgOf(t, `{"resource_server_ids":["1"],"jwt_access_token":true}`))
	if err == nil || errors.Is(err, ErrBadResourceAllowlist) {
		t.Fatalf("registry failure = %v, want an internal error", err)
	}
}

// exchange_scope_map: keys are scopes the subject resources declare, values
// lists of scopes the target resources declare, both looked up in the app's
// tenant.
func TestValidateOIDCResourceConfig_ExchangeScopeMap(t *testing.T) {
	ctx := context.Background()
	allow := func(_ context.Context, _ int64, ids []string) error {
		for _, id := range ids {
			if id != "1" && id != "2" {
				return ErrAllowlistRejected
			}
		}
		return nil
	}
	declared := map[string][]string{"1": {"gw:read", "gw:only"}, "2": {"up:read", "up:write"}}
	var calls [][]string
	var tenants []int64
	lister := func(_ context.Context, tenantID int64, ids []string) ([]string, error) {
		calls, tenants = append(calls, ids), append(tenants, tenantID)
		var out []string
		for _, id := range ids {
			out = append(out, declared[id]...)
		}
		return out, nil
	}
	base := `"resource_server_ids":["2"],"jwt_access_token":true,"exchange_subject_resource_ids":["1"]`
	eight := `["up:read","up:read","up:read","up:read","up:read","up:read","up:read","up:read"]`
	cases := []struct {
		name string
		cfg  string
		want error
	}{
		{"mapped", `{` + base + `,"exchange_scope_map":{"gw:read":["up:read","up:write"],"gw:only":["up:write"]}}`, nil},
		{"null", `{` + base + `,"exchange_scope_map":null}`, nil},
		{"empty", `{` + base + `,"exchange_scope_map":{}}`, nil},
		{"eight targets", `{` + base + `,"exchange_scope_map":{"gw:read":` + eight + `}}`, nil},
		{"nine targets", `{` + base + `,"exchange_scope_map":{"gw:read":` + strings.Replace(eight, "[", `["up:read",`, 1) + `}}`, ErrBadExchangeScopeMap},
		{"not an object", `{` + base + `,"exchange_scope_map":[["gw:read","up:read"]]}`, ErrBadExchangeScopeMap},
		{"key not a subject scope", `{` + base + `,"exchange_scope_map":{"up:read":["up:write"]}}`, ErrBadExchangeScopeMap},
		{"value not a target scope", `{` + base + `,"exchange_scope_map":{"gw:read":["gw:only"]}}`, ErrBadExchangeScopeMap},
		{"value not a list", `{` + base + `,"exchange_scope_map":{"gw:read":"up:read"}}`, ErrBadExchangeScopeMap},
		{"value empty", `{` + base + `,"exchange_scope_map":{"gw:read":[]}}`, ErrBadExchangeScopeMap},
		{"value not a string", `{` + base + `,"exchange_scope_map":{"gw:read":[1]}}`, ErrBadExchangeScopeMap},
		{"no subjects", `{"resource_server_ids":["2"],"jwt_access_token":true,"exchange_scope_map":{"gw:read":["up:read"]}}`, ErrBadExchangeScopeMap},
		{"no targets", `{"exchange_subject_resource_ids":["1"],"exchange_scope_map":{"gw:read":["up:read"]}}`, ErrBadExchangeScopeMap},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &Service{allowlistValidator: allow, declaredScopes: lister}
			err := s.validateOIDCResourceConfig(ctx, ProtocolOIDC, 10, cfgOf(t, tc.cfg))
			if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}

	// Each side is looked up against its own list, in the app's tenant.
	calls, tenants = nil, nil
	s := &Service{allowlistValidator: allow, declaredScopes: lister}
	if err := s.validateOIDCResourceConfig(ctx, ProtocolOIDC, 10, cfgOf(t, `{`+base+`,"exchange_scope_map":{"gw:read":["up:read"]}}`)); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || !slices.Equal(calls[0], []string{"1"}) || !slices.Equal(calls[1], []string{"2"}) || tenants[0] != 10 || tenants[1] != 10 {
		t.Fatalf("lister calls %v tenants %v", calls, tenants)
	}

	// Entry count is bounded before anything is looked up.
	many := map[string]any{}
	declared["1"] = nil
	for i := range maxExchangeScopeMap + 1 {
		name := "s" + strconv.Itoa(i)
		declared["1"] = append(declared["1"], name)
		many[name] = []string{"up:read"}
	}
	raw, _ := json.Marshal(map[string]any{"resource_server_ids": []string{"2"}, "jwt_access_token": true, "exchange_subject_resource_ids": []string{"1"}, "exchange_scope_map": many})
	if err := s.validateOIDCResourceConfig(ctx, ProtocolOIDC, 10, cfgOf(t, string(raw))); !errors.Is(err, ErrBadExchangeScopeMap) {
		t.Fatalf("%d entries = %v", len(many), err)
	}
	delete(many, "s0")
	raw, _ = json.Marshal(map[string]any{"resource_server_ids": []string{"2"}, "jwt_access_token": true, "exchange_subject_resource_ids": []string{"1"}, "exchange_scope_map": many})
	if err := s.validateOIDCResourceConfig(ctx, ProtocolOIDC, 10, cfgOf(t, string(raw))); err != nil {
		t.Fatalf("%d entries = %v", len(many), err)
	}

	// Unwired lister: a non-empty map cannot be checked and is refused; a
	// lookup failure is an internal error, not the admin's mistake.
	s = &Service{allowlistValidator: allow}
	if err := s.validateOIDCResourceConfig(ctx, ProtocolOIDC, 10, cfgOf(t, `{`+base+`,"exchange_scope_map":{"gw:read":["up:read"]}}`)); !errors.Is(err, ErrBadExchangeScopeMap) {
		t.Fatalf("unwired = %v", err)
	}
	if err := s.validateOIDCResourceConfig(ctx, ProtocolOIDC, 10, cfgOf(t, `{`+base+`,"exchange_scope_map":{}}`)); err != nil {
		t.Fatalf("empty unwired = %v", err)
	}
	s.declaredScopes = func(context.Context, int64, []string) ([]string, error) { return nil, errors.New("db down") }
	err := s.validateOIDCResourceConfig(ctx, ProtocolOIDC, 10, cfgOf(t, `{`+base+`,"exchange_scope_map":{"gw:read":["up:read"]}}`))
	if err == nil || errors.Is(err, ErrBadExchangeScopeMap) {
		t.Fatalf("lookup failure = %v, want an internal error", err)
	}
}
