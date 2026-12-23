package externalidp

import (
	"context"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"gorm.io/datatypes"
)

// capturingProvider is a Provider whose Authorize records the state token it
// was handed, so a test can recover the opaque state minted by
// StartLogin/StartBind and feed it straight into FinishLogin — mirroring what
// a real OAuth round-trip does via the redirect URI query string.
type capturingProvider struct {
	identity  ExternalIdentity
	lastState string
}

func (capturingProvider) Type() string { return "bindtest" }

func (p *capturingProvider) Authorize(_ context.Context, req *AuthorizeRequest) (*AuthorizeResponse, error) {
	p.lastState = req.State
	return &AuthorizeResponse{URL: "https://idp.test/auth?state=" + req.State}, nil
}

func (p *capturingProvider) Exchange(context.Context, *CallbackRequest) (*ExternalIdentity, error) {
	return &p.identity, nil
}

// bindStateService builds a Service wired to a capturingProvider, so a test
// can drive a real StartLogin/StartBind → FinishLogin round-trip through
// Redis instead of hand-seeding a stateEntry.
func bindStateService(t *testing.T, rdb *redis.Client, idp *ExternalIDP, provider *capturingProvider) *Service {
	t.Helper()
	reg := NewRegistry()
	reg.Register("bindtest", func(*ExternalIDP) (Provider, error) { return provider, nil })
	return &Service{repo: flowRepo{idp: idp}, rdb: rdb, registry: reg}
}

// A bind flow (StartBind) must carry the caller's user id all the way through
// Redis to the callback: FinishLogin has to return the SAME BindUserID that
// was passed into StartBind, recovered from the stored state — not from any
// value the test could smuggle in via arguments to FinishLogin itself (it
// only takes state + code). This is the property the identity-rebind callback
// branch depends on: without it, nothing distinguishes a bind callback from a
// login callback.
func TestStartBind_RoundTripsBindUserIDThroughState(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	const (
		idpID      = int64(9001)
		tenantID   = int64(42)
		bindUserID = int64(555555)
	)
	idp := &ExternalIDP{ID: idpID, TenantID: tenantID, Type: "bindtest", Code: "b1", Status: StatusEnabled, Config: datatypes.JSON("{}")}
	provider := &capturingProvider{identity: ExternalIdentity{ProviderType: "bindtest", ProviderID: "b1", ExternalID: "ext-bind"}}
	svc := bindStateService(t, rdb, idp, provider)

	ctx := context.Background()
	started, err := svc.StartBind(ctx, tenantID, "b1", "http://backend.test/callback", "/profile/identities", bindUserID)
	if err != nil {
		t.Fatalf("StartBind: %v", err)
	}
	if provider.lastState == "" {
		t.Fatal("provider never received a state token from StartBind")
	}

	_, _, finalURL, gotBindUserID, err := svc.FinishLogin(ctx, provider.lastState, "authcode", started.BrowserSecret)
	if err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}
	if gotBindUserID != bindUserID {
		t.Fatalf("FinishLogin bind user id: want %d, got %d — bind intent was lost between StartBind and the callback", bindUserID, gotBindUserID)
	}
	if finalURL != "/profile/identities" {
		t.Fatalf("FinishLogin finalURL: want %q, got %q", "/profile/identities", finalURL)
	}

	// State is single-use (GetDel): re-finishing the same token must fail,
	// otherwise a leaked callback URL could be replayed to rebind repeatedly.
	if _, _, _, _, err := svc.FinishLogin(ctx, provider.lastState, "authcode", started.BrowserSecret); err == nil {
		t.Fatal("expected an error re-finishing an already-consumed state token")
	}
}

// An ordinary login flow (StartLogin) must carry a ZERO bind user id through
// the same round-trip. This is what lets the callback tell the two intents
// apart: if StartLogin ever leaked a non-zero BindUserID, any anonymous
// sign-in would look like an authenticated user's bind request.
func TestStartLogin_RoundTripsZeroBindUserIDThroughState(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	const (
		idpID    = int64(9002)
		tenantID = int64(42)
	)
	idp := &ExternalIDP{ID: idpID, TenantID: tenantID, Type: "bindtest", Code: "l1", Status: StatusEnabled, Config: datatypes.JSON("{}")}
	provider := &capturingProvider{identity: ExternalIdentity{ProviderType: "bindtest", ProviderID: "l1", ExternalID: "ext-login"}}
	svc := bindStateService(t, rdb, idp, provider)

	ctx := context.Background()
	started, err := svc.StartLogin(ctx, tenantID, "l1", "http://backend.test/callback", "/apps")
	if err != nil {
		t.Fatalf("StartLogin: %v", err)
	}
	if provider.lastState == "" {
		t.Fatal("provider never received a state token from StartLogin")
	}

	_, _, _, gotBindUserID, err := svc.FinishLogin(ctx, provider.lastState, "authcode", started.BrowserSecret)
	if err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}
	if gotBindUserID != 0 {
		t.Fatalf("FinishLogin bind user id: want 0 for a login flow, got %d", gotBindUserID)
	}
}

// StartBind refuses a zero user id outright rather than persisting an
// ambiguous state entry that FinishLogin could confuse with a login flow.
func TestStartBind_RejectsZeroBindUserID(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	idp := &ExternalIDP{ID: 9003, TenantID: 42, Type: "bindtest", Code: "b2", Status: StatusEnabled, Config: datatypes.JSON("{}")}
	provider := &capturingProvider{identity: ExternalIdentity{ProviderType: "bindtest", ProviderID: "b2"}}
	svc := bindStateService(t, rdb, idp, provider)

	if _, err := svc.StartBind(context.Background(), 42, "b2", "http://backend.test/callback", "/profile", 0); err == nil {
		t.Fatal("expected StartBind to reject a zero bind user id")
	}
}
