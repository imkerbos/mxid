package oidcop

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/imkerbos/mxid/internal/protocol/resolver"
)

// Scopes declared by resource servers: end to end through the real op stack,
// like the rest of resource_test.go.

func declareScopes(e *rsEnv, gateway, other []string) {
	e.registry.set(func(rows []resolver.ResourceServer) {
		rows[0].Scopes = gateway
		rows[1].Scopes = other
	})
}

// allowBoth puts the second resource in the client's allowlist too, so a
// scope of the other resource is one the client could legitimately get —
// just not in a request for this one.
func allowBoth(t *testing.T, e *rsEnv) {
	e.apps.setConfig(t, rsMCPClient, map[string]any{
		"token_endpoint_auth_method":     "none",
		"grant_types":                    []string{"authorization_code", "refresh_token"},
		"scopes":                         []string{"groups"},
		"resource_server_ids":            []string{strconv.FormatInt(rsGatewayID, 10), strconv.FormatInt(rsOtherID, 10)},
		"jwt_access_token":               true,
		"resource_access_token_lifetime": 300,
	})
}

func withScope(scope string, resource ...string) url.Values {
	v := url.Values{"scope": {scope}}
	if len(resource) > 0 {
		v["resource"] = resource
	}
	return v
}

func responseScopes(body map[string]any) []string {
	s, _ := body["scope"].(string)
	return strings.Fields(s)
}

func TestResourceScope_GrantedAndCarried(t *testing.T) {
	e := newRSEnv(t)
	allowBoth(t, e)
	declareScopes(e, []string{"gw:read", "gw:write"}, []string{"other:admin"})
	code := e.login(rsMCPClient, withScope("openid groups offline_access gw:read other:admin undeclared", rsGateway))
	status, body := e.exchange(rsMCPClient, code, nil)
	if status != http.StatusOK {
		t.Fatalf("exchange = %d %v", status, body)
	}
	at := jwtClaims(t, body["access_token"].(string))
	if at["scope"] != "gw:read" {
		t.Errorf("scope claim = %v, want gw:read", at["scope"])
	}
	got := responseScopes(body)
	for _, want := range []string{"openid", "groups", "offline_access", "gw:read"} {
		if !slices.Contains(got, want) {
			t.Errorf("token response scope %v lacks %s", got, want)
		}
	}
	for _, never := range []string{"other:admin", "undeclared", "gw:write"} {
		if slices.Contains(got, never) {
			t.Errorf("token response scope %v carries %s", got, never)
		}
	}
	if _, ok := jwtClaims(t, body["id_token"].(string))["scope"]; ok {
		t.Error("id_token carries a scope claim")
	}
}

// A resource that declares nothing issues the token it issued before scopes
// existed: no scope claim at all.
func TestResourceScope_NoneDeclaredNoClaim(t *testing.T) {
	e := newRSEnv(t)
	code := e.login(rsMCPClient, withScope("openid groups offline_access gw:read", rsGateway))
	_, body := e.exchange(rsMCPClient, code, nil)
	if _, ok := jwtClaims(t, body["access_token"].(string))["scope"]; ok {
		t.Errorf("scope claim present with nothing declared: %v", body)
	}
	if slices.Contains(responseScopes(body), "gw:read") {
		t.Error("undeclared scope granted")
	}
}

// Without a resource there is nothing to hold a resource scope for.
func TestResourceScope_DroppedWithoutResource(t *testing.T) {
	e := newRSEnv(t)
	declareScopes(e, []string{"gw:read"}, nil)
	code := e.login(rsMCPClient, withScope("openid groups offline_access gw:read"))
	_, body := e.exchange(rsMCPClient, code, nil)
	if slices.Contains(responseScopes(body), "gw:read") {
		t.Errorf("resource scope granted without a resource: %v", responseScopes(body))
	}
	if _, ok := jwtClaims(t, body["access_token"].(string))["scope"]; ok {
		t.Error("unbound token carries a scope claim")
	}
}

// A client without an allowlist is not touched: an unknown scope is dropped
// by op's own filter, exactly as before.
func TestResourceScope_LegacyClientStrict(t *testing.T) {
	e := newRSEnv(t)
	declareScopes(e, []string{"gw:read"}, nil)
	code := e.login(rsLegacy, withScope("openid groups gw:read"))
	_, body := e.exchange(rsLegacy, code, nil)
	if got := responseScopes(body); !slices.Equal(got, []string{"openid", "groups"}) {
		t.Errorf("legacy scopes = %v, want [openid groups]", got)
	}
}

// Every issuance recomputes the scopes against the registry: removing one
// stops it at the next refresh, and declaring it again brings it back, the
// way disabling and enabling a resource does.
func TestResourceScope_RefreshFollowsRegistry(t *testing.T) {
	e := newRSEnv(t)
	declareScopes(e, []string{"gw:read", "gw:write"}, nil)
	code := e.login(rsMCPClient, withScope("openid groups offline_access gw:read gw:write", rsGateway))
	_, body := e.exchange(rsMCPClient, code, nil)
	if got := jwtClaims(t, body["access_token"].(string))["scope"]; got != "gw:read gw:write" {
		t.Fatalf("initial scope claim = %v", got)
	}

	declareScopes(e, []string{"gw:read"}, nil)
	status, again := e.refresh(rsMCPClient, body["refresh_token"].(string), nil)
	if status != http.StatusOK {
		t.Fatalf("refresh = %d %v", status, again)
	}
	if got := jwtClaims(t, again["access_token"].(string))["scope"]; got != "gw:read" {
		t.Errorf("scope claim after removal = %v, want gw:read", got)
	}
	if slices.Contains(responseScopes(again), "gw:write") {
		t.Errorf("refresh response still lists the removed scope: %v", responseScopes(again))
	}

	declareScopes(e, nil, nil)
	_, third := e.refresh(rsMCPClient, again["refresh_token"].(string), nil)
	if _, ok := jwtClaims(t, third["access_token"].(string))["scope"]; ok {
		t.Errorf("scope claim with nothing declared: %v", third)
	}

	declareScopes(e, []string{"gw:read", "gw:write"}, nil)
	_, fourth := e.refresh(rsMCPClient, third["refresh_token"].(string), nil)
	if got := jwtClaims(t, fourth["access_token"].(string))["scope"]; got != "gw:read gw:write" {
		t.Errorf("scope claim after declaring again = %v, want gw:read gw:write", got)
	}
}

// A scope removed between authorization and code exchange is not issued.
func TestResourceScope_ExchangeRechecks(t *testing.T) {
	e := newRSEnv(t)
	declareScopes(e, []string{"gw:read", "gw:write"}, nil)
	code := e.login(rsMCPClient, withScope("openid groups offline_access gw:write", rsGateway))
	declareScopes(e, []string{"gw:read"}, nil)
	_, body := e.exchange(rsMCPClient, code, nil)
	if _, ok := jwtClaims(t, body["access_token"].(string))["scope"]; ok {
		t.Errorf("removed scope still issued: %v", body)
	}
	if slices.Contains(responseScopes(body), "gw:write") {
		t.Errorf("response lists the removed scope: %v", responseScopes(body))
	}
}

// The scope claim of a resource token is built only from scopes the resource
// check loaded in the same token request; without that, minting fails.
func TestResourceScope_ClaimsRequireTheCheck(t *testing.T) {
	e := newRSEnv(t)
	ctx := context.Background()
	user := strconv.FormatInt(rsUserID, 10)
	bound := &authRequest{ClientID: rsMCPClient, UserID: user, ResourceID: rsGatewayID, Resource: rsGateway, Scopes: []string{"gw:read"}}
	if _, err := e.storage.GetPrivateClaimsFromRequest(ctx, bound, nil); err == nil {
		t.Fatal("resource token claims built without the resource scope check")
	}
	rt := &refreshTokenRequest{refreshToken: &refreshToken{ClientID: rsMCPClient, UserID: user, ResourceID: rsGatewayID, Scopes: []string{"gw:read"}}}
	if _, err := e.storage.GetPrivateClaimsFromRequest(ctx, rt, nil); err == nil {
		t.Fatal("refresh: resource token claims built without the resource scope check")
	}
	bound.setResourceScopes([]string{"gw:read"})
	claims, err := e.storage.GetPrivateClaimsFromRequest(ctx, bound, nil)
	if err != nil || claims["scope"] != "gw:read" {
		t.Fatalf("checked request: claims=%v err=%v", claims, err)
	}
	// An unbound request needs no check and gets no claim.
	free := &authRequest{ClientID: rsMCPClient, UserID: user, Scopes: []string{"gw:read"}}
	if claims, err := e.storage.GetPrivateClaimsFromRequest(ctx, free, nil); err != nil || claims["scope"] != nil {
		t.Fatalf("unbound request: claims=%v err=%v", claims, err)
	}
}

func TestValidScopeToken(t *testing.T) {
	for s, want := range map[string]bool{
		"gw:read": true, "!#[]~": true, strings.Repeat("a", 64): true,
		"": false, strings.Repeat("a", 65): false, "a b": false, `a"b`: false,
		`a\b`: false, "a\x7f": false, "a\tb": false, "读": false,
	} {
		if got := validScopeToken(s); got != want {
			t.Errorf("validScopeToken(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestResourceScopeClaim(t *testing.T) {
	cases := []struct {
		granted, declared []string
		want              string
	}{
		{nil, []string{"a"}, ""},
		{[]string{"a"}, nil, ""},
		{[]string{"openid", "a", "b", "c"}, []string{"c", "a"}, "a c"},
		{[]string{"a", "a"}, []string{"a"}, "a"},
	}
	for _, tc := range cases {
		if got := resourceScopeClaim(tc.granted, tc.declared); got != tc.want {
			t.Errorf("resourceScopeClaim(%v, %v) = %q, want %q", tc.granted, tc.declared, got, tc.want)
		}
	}
}

// IsScopeAllowed is only a form check for resource clients; the strict
// answer for every other caller is allowsConfiguredScope.
func TestScopeAllowance(t *testing.T) {
	resourceClient := &oidcClient{cfg: clientConfig{Scopes: []string{"groups"}, ResourceServerIDs: []string{"1"}}}
	plain := &oidcClient{cfg: clientConfig{Scopes: []string{"groups"}}}
	if !resourceClient.IsScopeAllowed("gw:read") || resourceClient.IsScopeAllowed("a b") {
		t.Error("resource client: well-formed scope must pass the first filter, malformed must not")
	}
	if resourceClient.allowsConfiguredScope("gw:read") {
		t.Error("allowsConfiguredScope accepted an unconfigured scope")
	}
	if plain.IsScopeAllowed("gw:read") {
		t.Error("client without allowlist accepted an unconfigured scope")
	}
	for _, c := range []*oidcClient{resourceClient, plain} {
		if !c.IsScopeAllowed("openid") || !c.IsScopeAllowed("groups") || !c.allowsConfiguredScope("offline_access") {
			t.Error("standard or configured scope refused")
		}
	}
	res := &grantedResource{Scopes: []string{"gw:read"}}
	if got := narrowScopes(resourceClient, []string{"openid", "groups", "gw:read", "gw:write"}, res); !slices.Equal(got, []string{"openid", "groups", "gw:read"}) {
		t.Errorf("narrowScopes = %v", got)
	}
	if got := narrowScopes(resourceClient, []string{"openid", "gw:read"}, nil); !slices.Equal(got, []string{"openid"}) {
		t.Errorf("narrowScopes without resource = %v", got)
	}
}

// The stored authorization request — what the consent page shows and the
// code carries — already holds only the scopes this resource declares.
func TestResourceScope_AuthorizeNarrows(t *testing.T) {
	e := newRSEnv(t)
	allowBoth(t, e)
	declareScopes(e, []string{"gw:read"}, []string{"other:admin"})
	resp := e.authorize(rsMCPClient, withScope("openid groups gw:read other:admin undeclared", rsGateway))
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Query().Get("authRequestID") == "" {
		t.Fatalf("no auth request: %q", resp.Header.Get("Location"))
	}
	ar, err := e.storage.AuthRequestByID(context.Background(), loc.Query().Get("authRequestID"))
	if err != nil {
		t.Fatal(err)
	}
	if got := ar.GetScopes(); !slices.Equal(got, []string{"openid", "groups", "gw:read"}) {
		t.Errorf("stored scopes = %v, want [openid groups gw:read]", got)
	}
}

// client_credentials has no authorization step to narrow resource scopes, so
// it accepts only configured ones.
func TestResourceScope_ClientCredentialsStrict(t *testing.T) {
	e := newRSEnv(t)
	declareScopes(e, []string{"gw:read"}, nil)
	req, err := e.storage.ClientCredentialsTokenRequest(context.Background(), rsMCPClient, []string{"groups", "gw:read"})
	if err != nil {
		t.Fatal(err)
	}
	if got := req.GetScopes(); !slices.Equal(got, []string{"groups"}) {
		t.Errorf("client_credentials scopes = %v, want [groups]", got)
	}
}
