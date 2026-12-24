package oidcop

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
	"gorm.io/gorm"

	"github.com/imkerbos/mxid/internal/domain/oidckey"
	"github.com/imkerbos/mxid/internal/protocol/resolver"
	"github.com/imkerbos/mxid/pkg/event"
)

// End-to-end tests for RFC 8707 resource indicators, driven through the real
// zitadel HTTP stack mounted the way production mounts it (Mount + the
// resource wrapper), so they prove the parameter actually survives op's
// decoder and reaches Storage — not just that Storage would act on it.

const (
	rsGateway     = "https://mcp.example.com/mcp"
	rsGatewayID   = int64(9001)
	rsOther       = "https://other.example.com"
	rsOtherID     = int64(9002)
	rsTenant      = int64(7)
	rsUserID      = int64(42)
	rsMCPClient   = "gateway-client"
	rsLegacy      = "grafana"
	rsRedirect    = "http://127.0.0.1/callback"
	rsVerifier    = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXkdBjftJeZ4CVP"
	rsIssuerURL   = "https://idp.example.com/protocol/oidc"
	rsMountPrefix = "/protocol/oidc"
)

// --- fakes -------------------------------------------------------------------

type rsApps struct {
	resolver.AppResolver
	mu   sync.Mutex
	apps map[string]*resolver.AppConfig
}

func (f *rsApps) GetAppByClientID(_ context.Context, id string) (*resolver.AppConfig, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a, ok := f.apps[id]; ok {
		cp := *a
		return &cp, nil
	}
	return nil, fmt.Errorf("resolve app by client_id: %w", gorm.ErrRecordNotFound)
}

func (f *rsApps) setConfig(t *testing.T, clientID string, cfg map[string]any) {
	t.Helper()
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.apps[clientID].ProtocolConfig = b
	f.mu.Unlock()
}

type rsIdentity struct {
	resolver.IdentityResolver
	mu    sync.Mutex
	users map[int64]*resolver.IdentityInfo
	err   error
}

func (f *rsIdentity) ResolveUser(_ context.Context, id int64) (*resolver.IdentityInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	u, ok := f.users[id]
	if !ok {
		return nil, nil
	}
	cp := *u
	return &cp, nil
}

func (f *rsIdentity) ResolveClaims(_ context.Context, id int64, _ []string) (map[string]any, error) {
	return map[string]any{"sub": strconv.FormatInt(id, 10)}, nil
}

type rsRoles struct{ roles []string }

func (f rsRoles) ResolveAppRoles(context.Context, int64, int64, int64) ([]string, error) {
	return f.roles, nil
}

type rsAccess struct {
	mu      sync.Mutex
	allowed bool
	err     error
}

func (f *rsAccess) CheckAppAccess(context.Context, int64, int64, int64) (bool, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.allowed, "", f.err
}

type rsRegistry struct {
	mu   sync.Mutex
	rows []resolver.ResourceServer
	err  error
}

func (f *rsRegistry) ResourceServersByIDs(_ context.Context, ids []int64) ([]resolver.ResourceServer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	var out []resolver.ResourceServer
	for _, r := range f.rows {
		for _, id := range ids {
			if r.ID == id {
				out = append(out, r)
			}
		}
	}
	return out, nil
}

func (f *rsRegistry) set(fn func(rows []resolver.ResourceServer)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f.rows)
	// The database keeps scope names unique per tenant
	// (uq_oidc_resource_server_scope_name); a fixture that breaks it tests a
	// state production cannot reach.
	seen := map[string]int64{}
	for _, r := range f.rows {
		for _, sc := range r.Scopes {
			key := strconv.FormatInt(r.TenantID, 10) + "/" + sc
			if other, dup := seen[key]; dup && other != r.ID {
				panic("fixture declares scope " + sc + " on two resource servers of one tenant")
			}
			seen[key] = r.ID
		}
	}
}

type rsKeys struct{ key *rsa.PrivateKey }

func (k rsKeys) LoadActiveSigningKey(context.Context) (*rsa.PrivateKey, string, string, error) {
	return k.key, "kid-1", "RS256", nil
}

func (k rsKeys) ListVerificationKeys(context.Context) ([]oidckey.VerificationKey, error) {
	return []oidckey.VerificationKey{{KID: "kid-1", Algorithm: "RS256", Public: &k.key.PublicKey}}, nil
}

// --- harness -----------------------------------------------------------------

type rsEnv struct {
	t        *testing.T
	srv      *httptest.Server
	storage  *Storage
	apps     *rsApps
	identity *rsIdentity
	access   *rsAccess
	registry *rsRegistry
	docs     *fakeDocs
	metadata *ClientMetadataResolver
	mu       sync.Mutex
	events   []event.Event
	// portalHome is read per request, as the runtime setting is.
	portalHome string
	// authAt is when the next login happens; zero means now.
	authAt time.Time
}

func newRSEnv(t *testing.T) *rsEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	env := &rsEnv{
		t: t,
		apps: &rsApps{apps: map[string]*resolver.AppConfig{
			rsMCPClient: {ID: 100, TenantID: rsTenant, Protocol: "oidc", ClientType: "native", Status: 1, ClientID: rsMCPClient, RedirectURIs: []string{rsRedirect}},
			rsLegacy:    {ID: 200, TenantID: rsTenant, Protocol: "oidc", ClientType: "native", Status: 1, ClientID: rsLegacy, RedirectURIs: []string{rsRedirect}},
		}},
		identity: &rsIdentity{users: map[int64]*resolver.IdentityInfo{
			rsUserID: {ID: rsUserID, TenantID: rsTenant, Username: "alice", Groups: []string{"sre"}, Status: 1, DisplayName: "access"},
		}},
		access: &rsAccess{allowed: true},
		registry: &rsRegistry{rows: []resolver.ResourceServer{
			{ID: rsGatewayID, TenantID: rsTenant, Identifier: rsGateway, Name: "MCP Gateway", Enabled: true},
			{ID: rsOtherID, TenantID: rsTenant, Identifier: rsOther, Name: "Other", Enabled: true},
		}},
	}
	env.apps.setConfig(t, rsMCPClient, map[string]any{
		"token_endpoint_auth_method":     "none",
		"grant_types":                    []string{"authorization_code", "refresh_token"},
		"scopes":                         []string{"groups"},
		"resource_server_ids":            []string{strconv.FormatInt(rsGatewayID, 10)},
		"jwt_access_token":               true,
		"resource_access_token_lifetime": 300,
	})
	env.apps.setConfig(t, rsLegacy, map[string]any{
		"token_endpoint_auth_method": "none",
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"scopes":                     []string{"groups"},
		"access_token_lifetime":      3600, // written by the console for years, never read
	})

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	bus := event.NewBus(zap.NewNop())
	for _, typ := range []string{event.OIDCResourceDenied, event.OIDCTokenIssued, event.OIDCTokenRefreshed} {
		bus.Subscribe(typ, func(_ context.Context, e event.Event) {
			env.mu.Lock()
			env.events = append(env.events, e)
			env.mu.Unlock()
		})
	}
	env.docs = &fakeDocs{docs: map[string]string{}}
	env.metadata = newClientMetadataResolver(rdb, nil, env.docs.fetch)
	clients := NewClientStore(env.apps, func(id string) string { return "/login?authRequestID=" + id }).
		WithClientMetadata(env.metadata)
	claims := NewClaimsStore(env.identity, env.apps, nil, rsRoles{roles: []string{"viewer"}})
	env.storage = NewStorage(rdb, rsKeys{key: key}, clients, claims, claims, bus, DefaultConfig()).
		WithResourceServers(env.registry, env.access, claims)

	var cryptoKey [32]byte
	provider, err := NewProvider(rsIssuerURL, env.storage, cryptoKey, true, nil, func(context.Context) (string, bool) { return env.portalHome, env.portalHome != "" })
	if err != nil {
		t.Fatal(err)
	}
	engine := gin.New()
	Mount(engine.Group("/protocol"), rsMountPrefix, provider)
	env.srv = httptest.NewServer(engine)
	t.Cleanup(env.srv.Close)
	return env
}

var rsHTTP = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func pkceChallenge(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// authorize starts an authorization request and returns the Location header.
func (e *rsEnv) authorize(clientID string, extra url.Values) *http.Response {
	e.t.Helper()
	q := url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"http://127.0.0.1:53111/callback"},
		"response_type":         {"code"},
		"scope":                 {"openid groups offline_access"},
		"state":                 {"st"},
		"code_challenge":        {pkceChallenge(rsVerifier)},
		"code_challenge_method": {"S256"},
	}
	for k, v := range extra {
		q[k] = v
	}
	resp, err := rsHTTP.Get(e.srv.URL + rsMountPrefix + "/authorize?" + q.Encode())
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

// login completes an authorization request as the bridge would and returns
// the authorization code.
func (e *rsEnv) login(clientID string, extra url.Values) string {
	e.t.Helper()
	return e.loginAs(clientID, rsUserID, "", extra)
}

func (e *rsEnv) loginAs(clientID string, userID int64, sid string, extra url.Values) string {
	e.t.Helper()
	resp := e.authorize(clientID, extra)
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Query().Get("authRequestID") == "" {
		e.t.Fatalf("authorize did not reach login: status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	id := loc.Query().Get("authRequestID")
	authAt := e.authAt
	if authAt.IsZero() {
		authAt = time.Now()
	}
	if err := e.storage.AuthRequestDone(context.Background(), id, strconv.FormatInt(userID, 10), authAt, []string{"pwd"}, sid); err != nil {
		e.t.Fatal(err)
	}
	cb, err := rsHTTP.Get(e.srv.URL + rsMountPrefix + "/authorize/callback?id=" + url.QueryEscape(id))
	if err != nil {
		e.t.Fatal(err)
	}
	cb.Body.Close()
	redir, err := url.Parse(cb.Header.Get("Location"))
	if err != nil || redir.Query().Get("code") == "" {
		e.t.Fatalf("callback gave no code: status=%d location=%q", cb.StatusCode, cb.Header.Get("Location"))
	}
	return redir.Query().Get("code")
}

func (e *rsEnv) token(form url.Values) (int, map[string]any) {
	e.t.Helper()
	resp, err := rsHTTP.PostForm(e.srv.URL+rsMountPrefix+"/token", form)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func (e *rsEnv) exchange(clientID, code string, extra url.Values) (int, map[string]any) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {"http://127.0.0.1:53111/callback"},
		"code_verifier": {rsVerifier},
	}
	for k, v := range extra {
		form[k] = v
	}
	return e.token(form)
}

func (e *rsEnv) refresh(clientID, rt string, extra url.Values) (int, map[string]any) {
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {clientID}, "refresh_token": {rt}}
	for k, v := range extra {
		form[k] = v
	}
	return e.token(form)
}

func (e *rsEnv) deniedReasons() []string {
	deadline := time.Now().Add(2 * time.Second)
	for {
		e.mu.Lock()
		var out []string
		for _, ev := range e.events {
			if ev.Type == event.OIDCResourceDenied {
				out = append(out, ev.Payload.(map[string]any)["reason"].(string))
			}
		}
		e.mu.Unlock()
		if len(out) > 0 || time.Now().After(deadline) {
			return out
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (e *rsEnv) eventsOf(typ string) []map[string]any {
	deadline := time.Now().Add(2 * time.Second)
	for {
		e.mu.Lock()
		var out []map[string]any
		for _, ev := range e.events {
			if ev.Type == typ {
				out = append(out, ev.Payload.(map[string]any))
			}
		}
		e.mu.Unlock()
		if len(out) > 0 || time.Now().After(deadline) {
			return out
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func jwtClaims(t *testing.T, tok string) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", tok)
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func audOf(m map[string]any) []string {
	switch v := m["aud"].(type) {
	case string:
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, x := range v {
			out = append(out, x.(string))
		}
		return out
	}
	return nil
}

func withResource(r ...string) url.Values { return url.Values{"resource": r} }

// --- tests -------------------------------------------------------------------

// The core path: a resource-bound JWT whose aud is exactly the gateway, that
// carries the markers a gateway checks, and whose id_token does not.
func TestResource_IssuesBoundJWT(t *testing.T) {
	e := newRSEnv(t)
	code := e.login(rsMCPClient, withResource(rsGateway))
	status, body := e.exchange(rsMCPClient, code, nil)
	if status != http.StatusOK {
		t.Fatalf("exchange status %d: %v", status, body)
	}
	at := jwtClaims(t, body["access_token"].(string))
	if aud := audOf(at); len(aud) != 1 || aud[0] != rsGateway {
		t.Fatalf("access token aud = %v, want [%s]", aud, rsGateway)
	}
	if at["token_use"] != "access" {
		t.Errorf("token_use = %v, want access", at["token_use"])
	}
	if _, ok := at["jti"]; !ok {
		t.Error("access token has no jti")
	}
	if _, ok := at["azp"]; ok {
		t.Error("access token carries azp; gateways use its absence to reject id_tokens")
	}
	if g, _ := at["groups"].([]any); len(g) != 1 || g[0] != "sre" {
		t.Errorf("groups = %v, want [sre]", at["groups"])
	}
	if r, _ := at["app_roles"].([]any); len(r) != 1 || r[0] != "viewer" {
		t.Errorf("app_roles = %v, want [viewer]", at["app_roles"])
	}
	if life := at["exp"].(float64) - at["iat"].(float64); life != 300 {
		t.Errorf("exp-iat = %v, want 300", life)
	}

	idt := jwtClaims(t, body["id_token"].(string))
	if _, ok := idt["token_use"]; ok {
		t.Error("id_token carries token_use")
	}
	if _, ok := idt["jti"]; ok {
		t.Error("id_token carries jti")
	}
	if idt["azp"] != rsMCPClient {
		t.Errorf("id_token azp = %v, want %s", idt["azp"], rsMCPClient)
	}
	if life := idt["exp"].(float64) - idt["iat"].(float64); life > 300 {
		t.Errorf("id_token lifetime %v exceeds the access token's 300s", life)
	}

	issued := e.eventsOf(event.OIDCTokenIssued)
	if len(issued) == 0 || issued[0]["resource"] != rsGateway {
		t.Errorf("token issued event = %v, want resource=%s", issued, rsGateway)
	}
}

// An app that never configured resources behaves exactly as before: opaque
// token, aud = client_id, 10 minutes — and the access_token_lifetime the
// console has always written stays ignored.
func TestResource_LegacyAppUnchanged(t *testing.T) {
	e := newRSEnv(t)
	code := e.login(rsLegacy, nil)
	status, body := e.exchange(rsLegacy, code, nil)
	if status != http.StatusOK {
		t.Fatalf("exchange status %d: %v", status, body)
	}
	if strings.Count(body["access_token"].(string), ".") == 2 {
		t.Error("legacy app received a JWT access token")
	}
	if exp := body["expires_in"].(float64); exp > 600 || exp < 590 {
		t.Errorf("expires_in = %v, want ~600 (global default)", exp)
	}
	idt := jwtClaims(t, body["id_token"].(string))
	if aud := audOf(idt); len(aud) != 1 || aud[0] != rsLegacy {
		t.Errorf("id_token aud = %v, want [%s]", aud, rsLegacy)
	}
}

// A legacy client sending a resource parameter is not suddenly refused: the
// parameter is ignored as it always was, and the token stays aud=client_id.
func TestResource_IgnoredWithoutAllowlist(t *testing.T) {
	e := newRSEnv(t)
	code := e.login(rsLegacy, withResource(rsGateway))
	status, body := e.exchange(rsLegacy, code, nil)
	if status != http.StatusOK {
		t.Fatalf("exchange status %d: %v", status, body)
	}
	idt := jwtClaims(t, body["id_token"].(string))
	if aud := audOf(idt); len(aud) != 1 || aud[0] != rsLegacy {
		t.Errorf("id_token aud = %v, want [%s]", aud, rsLegacy)
	}
}

// A resource client must use PKCE with S256 through the real authorize
// endpoint: zitadel alone requires a challenge only from public clients and
// accepts "plain" from them. Either gap is refused here, before any resource
// check, back to the validated redirect_uri.
func TestResource_AuthorizeRequiresS256PKCE(t *testing.T) {
	for name, extra := range map[string]url.Values{
		"no challenge": {"code_challenge": {""}, "code_challenge_method": {""}},
		"plain":        {"code_challenge": {rsVerifier}, "code_challenge_method": {"plain"}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newRSEnv(t)
			v := withResource(rsGateway)
			for k, val := range extra {
				v[k] = val
			}
			resp := e.authorize(rsMCPClient, v)
			loc, _ := url.Parse(resp.Header.Get("Location"))
			if loc == nil || loc.Query().Get("error") != "invalid_request" {
				t.Fatalf("Location = %q, want error=invalid_request", resp.Header.Get("Location"))
			}
			if !strings.HasPrefix(loc.String(), "http://127.0.0.1:53111/callback") {
				t.Errorf("error went to %q, not the validated redirect_uri", loc.String())
			}
		})
	}
}

// Every refusal at authorize time redirects invalid_target to the validated
// redirect_uri and issues nothing.
func TestResource_AuthorizeRefusals(t *testing.T) {
	cases := []struct {
		name   string
		values url.Values
		setup  func(e *rsEnv)
		reason string
	}{
		{"not in allowlist", withResource(rsOther), nil, "not_allowed"},
		{"unregistered", withResource("https://unknown.example.com"), nil, "not_allowed"},
		{"two resources", withResource(rsGateway, rsOther), nil, "multiple_resources"},
		{"malformed", withResource("not a uri"), nil, "malformed"},
		{"fragment", withResource(rsGateway + "#x"), nil, "malformed"},
		{"disabled", withResource(rsGateway), func(e *rsEnv) {
			e.registry.set(func(rows []resolver.ResourceServer) { rows[0].Enabled = false })
		}, "disabled"},
		{"other tenant", withResource(rsGateway), func(e *rsEnv) {
			e.registry.set(func(rows []resolver.ResourceServer) { rows[0].TenantID = 99 })
		}, "tenant_mismatch"},
		{"registry down", withResource(rsGateway), func(e *rsEnv) {
			e.registry.mu.Lock()
			e.registry.err = fmt.Errorf("db down")
			e.registry.mu.Unlock()
		}, "lookup_failed"},
		{"collides with client", withResource("https://grafana.example.com/mcp"), func(e *rsEnv) {
			e.registry.set(func(rows []resolver.ResourceServer) { rows[0].Identifier = "https://grafana.example.com/mcp" })
			e.apps.mu.Lock()
			e.apps.apps["https://grafana.example.com/mcp"] = &resolver.AppConfig{ID: 300, Protocol: "oidc", Status: 1, ClientID: "https://grafana.example.com/mcp"}
			e.apps.mu.Unlock()
			e.docs.set("https://grafana.example.com/mcp", doc(map[string]any{"client_id": "https://grafana.example.com/mcp"}))
		}, "collides_with_client"},
		// The check runs on the registered identifier — what becomes aud —
		// not on the case variant the client sent.
		{"collides with client, requested in another case", withResource("HTTPS://GRAFANA.EXAMPLE.COM/mcp"), func(e *rsEnv) {
			e.registry.set(func(rows []resolver.ResourceServer) { rows[0].Identifier = "https://grafana.example.com/mcp" })
			e.apps.mu.Lock()
			e.apps.apps["https://grafana.example.com/mcp"] = &resolver.AppConfig{ID: 300, Protocol: "oidc", Status: 1, ClientID: "https://grafana.example.com/mcp"}
			e.apps.mu.Unlock()
			e.docs.set("https://grafana.example.com/mcp", doc(map[string]any{"client_id": "https://grafana.example.com/mcp"}))
		}, "collides_with_client"},
		// An https client_id is a metadata-document client; one whose
		// document cannot be loaded is still refused, not waved through.
		{"collides with unloadable client", withResource("https://grafana.example.com"), func(e *rsEnv) {
			e.registry.set(func(rows []resolver.ResourceServer) { rows[0].Identifier = "https://grafana.example.com" })
			e.apps.mu.Lock()
			e.apps.apps["https://grafana.example.com"] = &resolver.AppConfig{ID: 300, Protocol: "oidc", Status: 1, ClientID: "https://grafana.example.com"}
			e.apps.mu.Unlock()
		}, "client_lookup_failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newRSEnv(t)
			if tc.setup != nil {
				tc.setup(e)
			}
			resp := e.authorize(rsMCPClient, tc.values)
			loc, _ := url.Parse(resp.Header.Get("Location"))
			if loc == nil || loc.Query().Get("error") != "invalid_target" {
				t.Fatalf("Location = %q, want error=invalid_target", resp.Header.Get("Location"))
			}
			if !strings.HasPrefix(loc.String(), "http://127.0.0.1:53111/callback") {
				t.Errorf("error went to %q, not the validated redirect_uri", loc.String())
			}
			if got := e.deniedReasons(); len(got) == 0 || got[0] != tc.reason {
				t.Errorf("denial reasons = %v, want [%s]", got, tc.reason)
			}
		})
	}
}

// The registry row is re-checked at code exchange: disabling the resource
// between login and exchange stops the token.
func TestResource_ExchangeRechecks(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(e *rsEnv)
		extra  url.Values
		reason string
	}{
		{"disabled before exchange", func(e *rsEnv) {
			e.registry.set(func(rows []resolver.ResourceServer) { rows[0].Enabled = false })
		}, nil, "disabled"},
		{"re-registered under same identifier", func(e *rsEnv) {
			e.registry.set(func(rows []resolver.ResourceServer) { rows[0].ID = 12345 })
		}, nil, "not_allowed"},
		{"allowlist cleared", func(e *rsEnv) {
			e.apps.setConfig(e.t, rsMCPClient, map[string]any{"token_endpoint_auth_method": "none", "scopes": []string{"groups"}})
		}, nil, "allowlist_cleared"},
		{"user removed from app", func(e *rsEnv) {
			e.access.mu.Lock()
			e.access.allowed = false
			e.access.mu.Unlock()
		}, nil, "access_denied"},
		{"different resource at token endpoint", nil, withResource(rsOther), "resource_mismatch"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newRSEnv(t)
			code := e.login(rsMCPClient, withResource(rsGateway))
			if tc.mutate != nil {
				tc.mutate(e)
			}
			status, body := e.exchange(rsMCPClient, code, tc.extra)
			if status == http.StatusOK || body["error"] != "invalid_target" {
				t.Fatalf("exchange = %d %v, want invalid_target", status, body)
			}
			if _, ok := body["access_token"]; ok {
				t.Fatal("a token was issued alongside the refusal")
			}
			if got := e.deniedReasons(); len(got) == 0 || got[0] != tc.reason {
				t.Errorf("denial reasons = %v, want [%s]", got, tc.reason)
			}
		})
	}
}

// Refresh keeps the original resource, cannot switch or widen it, and stops
// once the resource, the allowlist, the access policy or the user says no.
func TestResource_Refresh(t *testing.T) {
	t.Run("happy path keeps resource", func(t *testing.T) {
		e := newRSEnv(t)
		_, body := e.exchange(rsMCPClient, e.login(rsMCPClient, withResource(rsGateway)), nil)
		status, again := e.refresh(rsMCPClient, body["refresh_token"].(string), nil)
		if status != http.StatusOK {
			t.Fatalf("refresh = %d %v", status, again)
		}
		at := jwtClaims(t, again["access_token"].(string))
		if aud := audOf(at); len(aud) != 1 || aud[0] != rsGateway {
			t.Errorf("refreshed aud = %v", aud)
		}
		if ev := e.eventsOf(event.OIDCTokenRefreshed); len(ev) == 0 || ev[0]["resource"] != rsGateway {
			t.Errorf("refreshed event = %v", ev)
		}
	})
	refusals := []struct {
		name   string
		mutate func(e *rsEnv)
		extra  url.Values
		status int
		errStr string
	}{
		{"switch resource", nil, withResource(rsOther), 400, "invalid_target"},
		{"resource disabled", func(e *rsEnv) {
			e.registry.set(func(rows []resolver.ResourceServer) { rows[0].Enabled = false })
		}, nil, 400, "invalid_target"},
		{"removed from access policy", func(e *rsEnv) {
			e.access.mu.Lock()
			e.access.allowed = false
			e.access.mu.Unlock()
		}, nil, 400, "invalid_target"},
		{"user disabled", func(e *rsEnv) {
			e.identity.mu.Lock()
			e.identity.users[rsUserID].Status = 0
			e.identity.mu.Unlock()
		}, nil, 400, "invalid_grant"},
		{"client disabled", func(e *rsEnv) {
			e.apps.mu.Lock()
			e.apps.apps[rsMCPClient].Status = 0
			e.apps.mu.Unlock()
		}, nil, 400, "invalid_client"},
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			e := newRSEnv(t)
			_, body := e.exchange(rsMCPClient, e.login(rsMCPClient, withResource(rsGateway)), nil)
			if tc.mutate != nil {
				tc.mutate(e)
			}
			status, again := e.refresh(rsMCPClient, body["refresh_token"].(string), tc.extra)
			if status == http.StatusOK {
				t.Fatalf("refresh succeeded: %v", again)
			}
			if again["error"] != tc.errStr {
				t.Errorf("error = %v, want %s", again["error"], tc.errStr)
			}
			if _, ok := again["access_token"]; ok {
				t.Error("a token was issued alongside the refusal")
			}
		})
	}
}

// A grant made without a resource cannot gain one at refresh.
func TestResource_RefreshCannotAddResource(t *testing.T) {
	e := newRSEnv(t)
	_, body := e.exchange(rsMCPClient, e.login(rsMCPClient, nil), nil)
	status, again := e.refresh(rsMCPClient, body["refresh_token"].(string), withResource(rsGateway))
	if status == http.StatusOK || again["error"] != "invalid_target" {
		t.Fatalf("refresh = %d %v, want invalid_target", status, again)
	}
}

// Claim mappers cannot forge the claims a gateway authorizes on, in either
// token. The user controls display_name, so a mapper from it is the attack.
func TestResource_MappersCannotForgeReservedClaims(t *testing.T) {
	e := newRSEnv(t)
	e.apps.setConfig(t, rsMCPClient, map[string]any{
		"token_endpoint_auth_method":     "none",
		"grant_types":                    []string{"authorization_code", "refresh_token"},
		"scopes":                         []string{"groups"},
		"resource_server_ids":            []string{strconv.FormatInt(rsGatewayID, 10)},
		"jwt_access_token":               true,
		"resource_access_token_lifetime": 300,
		"id_token_userinfo_claims":       true,
		"claim_mappers": []map[string]string{
			{"claim": "token_use", "source": "user.display_name"},
			{"claim": "jti", "source": "user.username"},
			{"claim": "groups", "source": "user.display_name"},
			{"claim": "app_roles", "source": "user.display_name"},
			{"claim": "azp", "source": "user.display_name"},
			{"claim": "sid", "source": "user.display_name"},
			{"claim": "tenant_code", "source": "user.display_name"},
			{"claim": "amr", "source": "user.display_name"},
			{"claim": "acr", "source": "user.display_name"},
		},
	})
	status, body := e.exchange(rsMCPClient, e.login(rsMCPClient, withResource(rsGateway)), nil)
	if status != http.StatusOK {
		t.Fatalf("exchange = %d %v", status, body)
	}
	at := jwtClaims(t, body["access_token"].(string))
	if g, _ := at["groups"].([]any); len(g) != 1 || g[0] != "sre" {
		t.Errorf("groups = %v, want the identity's [sre]", at["groups"])
	}
	if r, _ := at["app_roles"].([]any); len(r) != 1 || r[0] != "viewer" {
		t.Errorf("app_roles = %v, want [viewer]", at["app_roles"])
	}
	// MXID does not write these itself, so only the reserved-key strip keeps
	// a mapper value out (an azp would also make the gateway's id_token
	// rule reject a genuine access token).
	for _, k := range []string{"azp", "sid", "tenant_code", "amr", "acr"} {
		if v, ok := at[k]; ok {
			t.Errorf("access token %s = %v, a mapper forged it", k, v)
		}
	}
	idt := jwtClaims(t, body["id_token"].(string))
	if _, ok := idt["token_use"]; ok {
		t.Errorf("id_token token_use = %v, a mapper forged it", idt["token_use"])
	}
	if _, ok := idt["jti"]; ok {
		t.Errorf("id_token jti = %v, a mapper forged it", idt["jti"])
	}
}

// A JWT access token is refused, not issued without groups, when the user
// cannot be resolved.
func TestResource_ClaimsFailureRefusesToken(t *testing.T) {
	e := newRSEnv(t)
	code := e.login(rsMCPClient, withResource(rsGateway))
	e.identity.mu.Lock()
	e.identity.err = fmt.Errorf("db down")
	e.identity.mu.Unlock()
	status, body := e.exchange(rsMCPClient, code, nil)
	if status == http.StatusOK {
		t.Fatalf("exchange succeeded with identity unavailable: %v", body)
	}
}

// idp_initiated must not skip the confirmation for a resource-bound request.
func TestResource_IdpInitiatedIgnored(t *testing.T) {
	e := newRSEnv(t)
	resp := e.authorize(rsMCPClient, url.Values{"resource": {rsGateway}, "idp_initiated": {"1"}})
	loc, _ := url.Parse(resp.Header.Get("Location"))
	ar, err := e.storage.AuthRequestByID(context.Background(), loc.Query().Get("authRequestID"))
	if err != nil {
		t.Fatal(err)
	}
	if ar.(*authRequest).IdpInitiated {
		t.Fatal("resource-bound request kept idp_initiated")
	}
	if ar.(*authRequest).ResourceName != "MCP Gateway" {
		t.Errorf("ResourceName = %q", ar.(*authRequest).ResourceName)
	}
}

// Out-of-range stored lifetime fails issuance rather than being clamped.
func TestResource_BadLifetimeRefuses(t *testing.T) {
	e := newRSEnv(t)
	code := e.login(rsMCPClient, withResource(rsGateway))
	e.apps.setConfig(t, rsMCPClient, map[string]any{
		"token_endpoint_auth_method":     "none",
		"scopes":                         []string{"groups"},
		"resource_server_ids":            []string{strconv.FormatInt(rsGatewayID, 10)},
		"jwt_access_token":               true,
		"resource_access_token_lifetime": 86400,
	})
	status, body := e.exchange(rsMCPClient, code, nil)
	if status == http.StatusOK || body["error"] != "invalid_target" {
		t.Fatalf("exchange = %d %v, want invalid_target", status, body)
	}
}

// Without the registry wired, a client with an allowlist is refused.
func TestResource_UnwiredRegistryFailsClosed(t *testing.T) {
	e := newRSEnv(t)
	e.storage.resources = nil
	resp := e.authorize(rsMCPClient, withResource(rsGateway))
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc == nil || loc.Query().Get("error") != "invalid_target" {
		t.Fatalf("Location = %q, want invalid_target", resp.Header.Get("Location"))
	}
}

// A resource split across query and body counts as two.
func TestResourceIndicator_CountsQueryAndBody(t *testing.T) {
	var got []string
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = resourceParamsFromContext(r.Context())
	})
	req := httptest.NewRequest(http.MethodPost, "/token?resource=a", strings.NewReader("resource=b&grant_type=x"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	withResourceIndicator(inner).ServeHTTP(httptest.NewRecorder(), req)
	if len(got) != 2 {
		t.Fatalf("resource values = %v, want both query and body", got)
	}
}

// The wrapper restores the body for op and the rate limiter, and refuses an
// oversized one.
func TestResourceIndicator_BodyHandling(t *testing.T) {
	var body string
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		body = r.PostForm.Get("grant_type")
	})
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader("grant_type=refresh_token"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	withResourceIndicator(inner).ServeHTTP(httptest.NewRecorder(), req)
	if body != "refresh_token" {
		t.Errorf("op saw grant_type %q after the wrapper read the body", body)
	}

	big := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader("x="+strings.Repeat("a", maxProtocolFormBody)))
	big.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	withResourceIndicator(inner).ServeHTTP(rec, big)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body status = %d, want 413", rec.Code)
	}
}

// Documented, not accidental: a resource-bound access token carries MXID's
// internal user id as sub (zitadel signs GetSubject(), and registered claims
// beat private ones), and the id_token issued alongside it carries the
// resource in aud next to client_id. The gateway rules in
// docs/integrations/mcp-gateway.md are written against exactly this.
func TestResource_SubjectAndIDTokenAudience(t *testing.T) {
	e := newRSEnv(t)
	status, body := e.exchange(rsMCPClient, e.login(rsMCPClient, withResource(rsGateway)), nil)
	if status != http.StatusOK {
		t.Fatalf("exchange = %d %v", status, body)
	}
	at := jwtClaims(t, body["access_token"].(string))
	if at["sub"] != strconv.FormatInt(rsUserID, 10) {
		t.Errorf("access token sub = %v, want the internal user id %d", at["sub"], rsUserID)
	}
	idt := jwtClaims(t, body["id_token"].(string))
	if aud := audOf(idt); len(aud) != 2 || aud[0] != rsGateway || aud[1] != rsMCPClient {
		t.Errorf("id_token aud = %v, want [%s %s]", aud, rsGateway, rsMCPClient)
	}
}

// A client with an allowlist gets JWT access tokens for requests WITHOUT a
// resource too (aud=client_id). They cannot be revoked either, so they get
// the same short lifetime.
func TestResource_UnboundTokenOfResourceClientIsShort(t *testing.T) {
	e := newRSEnv(t)
	status, body := e.exchange(rsMCPClient, e.login(rsMCPClient, nil), nil)
	if status != http.StatusOK {
		t.Fatalf("exchange = %d %v", status, body)
	}
	at := jwtClaims(t, body["access_token"].(string))
	if aud := audOf(at); len(aud) != 1 || aud[0] != rsMCPClient {
		t.Fatalf("aud = %v, want [%s]", aud, rsMCPClient)
	}
	if life := at["exp"].(float64) - at["iat"].(float64); life > 300 {
		t.Errorf("unbound access token lives %vs, want <= 300", life)
	}
}

// An allowlist entry must be the canonical decimal form: "09001" parses to
// the same id, but the delete guard's JSONB match on "9001" would miss it.
func TestResource_NonCanonicalAllowlistIDRefused(t *testing.T) {
	for _, id := range []string{"0" + strconv.FormatInt(rsGatewayID, 10), "+" + strconv.FormatInt(rsGatewayID, 10)} {
		t.Run(id, func(t *testing.T) {
			e := newRSEnv(t)
			e.apps.setConfig(t, rsMCPClient, map[string]any{
				"token_endpoint_auth_method": "none",
				"scopes":                     []string{"groups"},
				"resource_server_ids":        []string{id},
				"jwt_access_token":           true,
			})
			resp := e.authorize(rsMCPClient, withResource(rsGateway))
			loc, _ := url.Parse(resp.Header.Get("Location"))
			if loc == nil || loc.Query().Get("error") != "invalid_target" {
				t.Fatalf("authorize with allowlist %q: Location %v, want invalid_target", id, resp.Header.Get("Location"))
			}
			if r := e.deniedReasons(); len(r) != 1 || r[0] != "bad_allowlist" {
				t.Fatalf("reasons = %v, want [bad_allowlist]", r)
			}
		})
	}
}

// /authorize needs no authentication, so its refusals are audited at most
// once per client per window; refusals at the token endpoint are not
// throttled.
func TestResource_AuthorizeDenialsThrottled(t *testing.T) {
	e := newRSEnv(t)
	for range 5 {
		e.authorize(rsMCPClient, withResource(rsOther))
	}
	time.Sleep(200 * time.Millisecond)
	if r := e.deniedReasons(); len(r) != 1 {
		t.Fatalf("authorize denials audited = %v, want exactly 1", r)
	}

	for range 2 {
		code := e.login(rsMCPClient, withResource(rsGateway))
		e.registry.set(func(rows []resolver.ResourceServer) { rows[0].Enabled = false })
		if status, _ := e.exchange(rsMCPClient, code, nil); status == http.StatusOK {
			t.Fatal("exchange succeeded for a disabled resource")
		}
		e.registry.set(func(rows []resolver.ResourceServer) { rows[0].Enabled = true })
	}
	time.Sleep(200 * time.Millisecond)
	if r := e.deniedReasons(); len(r) != 3 {
		t.Fatalf("denials audited = %v, want 1 authorize + 2 exchange", r)
	}
}

// MCP clients may send the scheme and host in any case (the spec asks servers
// to accept it); the token still carries the identifier as registered, and the
// path stays case-sensitive.
func TestResource_SchemeAndHostCaseInsensitive(t *testing.T) {
	upper := "HTTPS://MCP.EXAMPLE.COM/mcp"

	e := newRSEnv(t)
	code := e.login(rsMCPClient, withResource(upper))
	status, body := e.exchange(rsMCPClient, code, withResource(upper))
	if status != http.StatusOK {
		t.Fatalf("exchange = %d %v", status, body)
	}
	if aud := audOf(jwtClaims(t, body["access_token"].(string))); len(aud) != 1 || aud[0] != rsGateway {
		t.Fatalf("aud = %v, want the registered [%s]", aud, rsGateway)
	}
	status, body = e.refresh(rsMCPClient, body["refresh_token"].(string), withResource("https://Mcp.Example.Com/mcp"))
	if status != http.StatusOK {
		t.Fatalf("refresh = %d %v", status, body)
	}
	if aud := audOf(jwtClaims(t, body["access_token"].(string))); len(aud) != 1 || aud[0] != rsGateway {
		t.Fatalf("refreshed aud = %v, want [%s]", aud, rsGateway)
	}

	e = newRSEnv(t)
	resp := e.authorize(rsMCPClient, withResource("https://mcp.example.com/MCP"))
	if loc := resp.Header.Get("Location"); !strings.Contains(loc, "error=invalid_target") {
		t.Fatalf("path in another case: location %q, want invalid_target", loc)
	}
	if got := e.deniedReasons(); len(got) == 0 || got[0] != "not_allowed" {
		t.Errorf("denial reasons = %v, want [not_allowed]", got)
	}
}
