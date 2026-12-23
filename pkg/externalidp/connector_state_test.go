package externalidp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"gorm.io/datatypes"

	"github.com/imkerbos/mxid/pkg/ee/registry"
)

// stateProvider returns a fixed connector state from Authorize and records the
// CallbackRequest Exchange receives.
type stateProvider struct {
	cs       map[string]string
	lastURL  string
	gotState map[string]string
	called   bool
}

func (*stateProvider) Type() string { return "statetest" }

func (p *stateProvider) Authorize(_ context.Context, req *AuthorizeRequest) (*AuthorizeResponse, error) {
	p.lastURL = "https://idp.example.com/auth?state=" + req.State
	return &AuthorizeResponse{URL: p.lastURL, ConnectorState: p.cs}, nil
}

func (p *stateProvider) Exchange(_ context.Context, req *CallbackRequest) (*ExternalIdentity, error) {
	p.called = true
	p.gotState = req.ConnectorState
	return &ExternalIdentity{ExternalID: "x"}, nil
}

func stateService(t *testing.T, p *stateProvider) (*Service, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	reg := NewRegistry()
	reg.Register("statetest", func(*ExternalIDP) (Provider, error) { return p, nil })
	idp := &ExternalIDP{ID: 31, TenantID: 42, Type: "statetest", Code: "s", Status: StatusEnabled, Config: datatypes.JSON("{}")}
	return &Service{repo: flowRepo{idp: idp}, rdb: rdb, registry: reg}, mr
}

func stateFromURL(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return u.Query().Get("state")
}

func TestConnectorState_RoundTripsThroughSingleUseEntry(t *testing.T) {
	p := &stateProvider{cs: map[string]string{"nonce": "n-1", "pkce_verifier": "v-1"}}
	svc, mr := stateService(t, p)
	ctx := context.Background()

	started, err := svc.StartLogin(ctx, 42, "s", "https://rp.example.com/cb", "/apps")
	if err != nil {
		t.Fatalf("StartLogin: %v", err)
	}
	state := stateFromURL(t, started.AuthorizeURL)
	keys := mr.Keys()
	if len(keys) != 1 || keys[0] != statePrefix+state {
		t.Fatalf("redis keys = %v, want exactly the one state entry", keys)
	}
	if ttl := mr.TTL(keys[0]); ttl <= 0 || ttl > stateTTL {
		t.Fatalf("state ttl = %v", ttl)
	}
	stored, _ := mr.Get(keys[0])
	if !strings.Contains(stored, `"connector_state"`) || !strings.Contains(stored, "v-1") {
		t.Fatalf("connector state not inside the state entry: %s", stored)
	}

	if _, _, _, _, err := svc.FinishLogin(ctx, state, "code", started.BrowserSecret); err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}
	if p.gotState["nonce"] != "n-1" || p.gotState["pkce_verifier"] != "v-1" || len(p.gotState) != 2 {
		t.Fatalf("Exchange got connector state %v", p.gotState)
	}
	p.called = false
	if _, _, _, _, err := svc.FinishLogin(ctx, state, "code", started.BrowserSecret); !errors.Is(err, ErrStateMismatch) {
		t.Fatalf("replayed state: err = %v, want ErrStateMismatch", err)
	}
	if p.called {
		t.Fatal("a replayed state reached Exchange")
	}
}

func TestConnectorState_EmptyForConnectorsThatReturnNone(t *testing.T) {
	p := &stateProvider{}
	svc, mr := stateService(t, p)
	ctx := context.Background()
	started, err := svc.StartLogin(ctx, 42, "s", "https://rp.example.com/cb", "/apps")
	if err != nil {
		t.Fatalf("StartLogin: %v", err)
	}
	state := stateFromURL(t, started.AuthorizeURL)
	stored, _ := mr.Get(statePrefix + state)
	if strings.Contains(stored, "connector_state") {
		t.Fatalf("empty connector state was serialized: %s", stored)
	}
	if _, _, _, _, err := svc.FinishLogin(ctx, state, "code", started.BrowserSecret); err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}
	if len(p.gotState) != 0 {
		t.Fatalf("Exchange got connector state %v, want none", p.gotState)
	}
}

func TestConnectorState_BoundsRefuseStart(t *testing.T) {
	cases := map[string]map[string]string{
		"too many keys":  {"a": "1", "b": "2", "c": "3", "d": "4", "e": "5"},
		"value too long": {"a": strings.Repeat("x", MaxConnectorStateValue+1)},
		"key too long":   {strings.Repeat("k", MaxConnectorStateKey+1): "1"},
		"empty key":      {"": "1"},
	}
	for name, cs := range cases {
		t.Run(name, func(t *testing.T) {
			svc, mr := stateService(t, &stateProvider{cs: cs})
			if _, err := svc.StartLogin(context.Background(), 42, "s", "https://rp.example.com/cb", "/apps"); err == nil {
				t.Fatal("StartLogin accepted out-of-bounds connector state")
			}
			if n := len(mr.Keys()); n != 0 {
				t.Fatalf("refused start still wrote %d redis keys", n)
			}
		})
	}
}

// The authorize URL must not be handed out unless its state entry is stored.
func TestStart_RedisFailureFailsStart(t *testing.T) {
	svc, mr := stateService(t, &stateProvider{cs: map[string]string{"nonce": "n"}})
	mr.Close()
	if u, err := svc.StartLogin(context.Background(), 42, "s", "https://rp.example.com/cb", "/apps"); err == nil {
		t.Fatalf("StartLogin succeeded with Redis down: %+v", u)
	}
}

// consoleSlugRequest drives one console callback and returns its Location.
func consoleSlugRequest(t *testing.T, resolver IdentityResolver, gate ConsoleGate, seed bool) string {
	t.Helper()
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	idp := &ExternalIDP{ID: 77, TenantID: 42, Type: "flowtest", Code: "c1", Config: datatypes.JSON("{}")}
	svc := flowService(t, rdb, idp, ExternalIdentity{ProviderType: "flowtest", ProviderID: "c1", ExternalID: "e"})
	h := NewConsoleHandler(ConsoleHandlerOpts{
		Svc: svc, Resolver: resolver, Gate: gate, TenantID: 42, ConsoleURL: "https://console.example.com",
	})
	state := "unknown-state"
	if seed {
		state = seedState(t, rdb, 77, 42, "/admin/")
	}
	r := gin.New()
	r.GET("/callback", h.callback)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, ownBrowser(httptest.NewRequest(http.MethodGet, "/callback?state="+state+"&code=c", nil), state))
	if w.Code != http.StatusFound {
		t.Fatalf("want 302, got %d", w.Code)
	}
	return w.Header().Get("Location")
}

func TestConsoleCallback_FailureRedirectCarriesOnlyASlug(t *testing.T) {
	leaky := fmt.Errorf("lookup identity: %w", errors.New(`pq: relation "mxid_user_identity" internal-detail <b>x</b>`))
	allow := ConsoleGate(func(context.Context, int64, int64) error { return nil })
	cases := []struct {
		name     string
		resolver IdentityResolver
		gate     ConsoleGate
		seed     bool
		want     string
	}{
		{"state missing or replayed", &flowResolver{userID: 1}, allow, false, "external_auth_failed"},
		{"resolver internal error", bindErrResolver{err: leaky}, allow, true, "external_auth_failed"},
		{"resolver deleted user", bindErrResolver{err: registry.ErrExternalUserDeleted}, allow, true, "external_user_deleted"},
		{"resolver ambiguous link", bindErrResolver{err: registry.ErrExternalLinkAmbiguous}, allow, true, "link_ambiguous"},
		{"gate: not authorized", &flowResolver{userID: 1}, func(context.Context, int64, int64) error { return registry.ErrConsoleNotAuthorized }, true, "console_not_authorized"},
		{"gate: built-in account", &flowResolver{userID: 1}, func(context.Context, int64, int64) error { return registry.ErrConsoleBuiltinAccount }, true, "builtin_local_only"},
		{"gate: unexpected error", &flowResolver{userID: 1}, func(context.Context, int64, int64) error { return leaky }, true, "external_auth_failed"},
	}
	closed := map[string]bool{
		"external_auth_failed": true, "external_user_deleted": true, "link_ambiguous": true,
		"external_id_taken": true, "identity_already_bound": true,
		"console_not_authorized": true, "builtin_local_only": true, "session": true,
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			loc := consoleSlugRequest(t, tc.resolver, tc.gate, tc.seed)
			u, err := url.Parse(loc)
			if err != nil {
				t.Fatalf("parse %q: %v", loc, err)
			}
			reason := u.Query().Get("reason")
			if reason != tc.want || !closed[reason] {
				t.Fatalf("reason = %q, want %q (location %s)", reason, tc.want, loc)
			}
			for _, frag := range []string{"pq", "relation", "internal-detail", "lookup", "<b>", "%3Cb", "not+authorized", "builtin+account", "not%20authorized"} {
				if strings.Contains(u.RawQuery, frag) {
					t.Fatalf("redirect %q leaks %q", loc, frag)
				}
			}
		})
	}
}
