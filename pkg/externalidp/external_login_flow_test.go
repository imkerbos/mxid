package externalidp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"gorm.io/datatypes"

	"github.com/imkerbos/mxid/pkg/session"
)

// ---- fakes for the full OAuth-callback flow ----

// flowProvider is a Provider whose Exchange returns a canned identity, standing
// in for a real IdP token exchange. Registered under a provider type with no
// sensitiveConfigKeys entry so decryptConfig is a no-op (no master key needed).
type flowProvider struct{ id ExternalIdentity }

func (flowProvider) Type() string { return "flowtest" }
func (flowProvider) Authorize(context.Context, *AuthorizeRequest) (*AuthorizeResponse, error) {
	return &AuthorizeResponse{URL: "https://idp.test/auth"}, nil
}
func (p flowProvider) Exchange(context.Context, *CallbackRequest) (*ExternalIdentity, error) {
	return &p.id, nil
}

// flowRepo is a minimal Repository; only GetByID is exercised by FinishLogin.
type flowRepo struct{ idp *ExternalIDP }

func (r flowRepo) Create(context.Context, *ExternalIDP) error { return nil }
func (r flowRepo) GetByID(context.Context, int64) (*ExternalIDP, error) {
	return r.idp, nil
}
func (r flowRepo) GetByCode(context.Context, int64, string) (*ExternalIDP, error) {
	return r.idp, nil
}
func (r flowRepo) Update(context.Context, *ExternalIDP) error                { return nil }
func (r flowRepo) Delete(context.Context, int64) error                       { return nil }
func (r flowRepo) List(context.Context, int64, bool) ([]*ExternalIDP, error) { return nil, nil }

// flowResolver maps the exchanged identity to a fixed local user id, recording
// that it was called (a real login always resolves before the session mint).
type flowResolver struct {
	userID int64
	called bool
}

func (r *flowResolver) Resolve(_ context.Context, _ *ResolverInput) (int64, string, error) {
	r.called = true
	return r.userID, "alice", nil
}

// stampSpy records the last-login stamp so the test can assert it fired with
// the resolved user id.
type stampSpy struct {
	calls  int
	userID int64
	ip     string
}

func (s *stampSpy) stamp(_ context.Context, id int64, ip string) error {
	s.calls++
	s.userID = id
	s.ip = ip
	return nil
}

// flowBrowserSecret is what start left in the browser of a seeded login.
const flowBrowserSecret = "flow-browser-secret"

// ownBrowser makes req come from the browser that started the seeded login.
func ownBrowser(req *http.Request, state string) *http.Request {
	req.AddCookie(&http.Cookie{Name: startCookieName(state), Value: flowBrowserSecret})
	return req
}

// seedState writes a valid OAuth state entry into Redis so FinishLogin resolves
// it to the seeded IdP/tenant. Returns the state token.
func seedState(t *testing.T, rdb *redis.Client, idpID, tenantID int64, finalURL string) string {
	t.Helper()
	const state = "flow-state-token"
	raw, err := json.Marshal(stateEntry{
		IdpID:          idpID,
		TenantID:       tenantID,
		RedirectURI:    "http://backend.test/callback",
		FinalReturnURL: finalURL,
		BrowserHash:    browserHash(flowBrowserSecret),
	})
	if err != nil {
		t.Fatalf("marshal state: %v", err)
	}
	if err := rdb.Set(context.Background(), statePrefix+state, raw, 5*time.Minute).Err(); err != nil {
		t.Fatalf("seed state: %v", err)
	}
	return state
}

func flowService(t *testing.T, rdb *redis.Client, idp *ExternalIDP, identity ExternalIdentity) *Service {
	t.Helper()
	reg := NewRegistry()
	reg.Register("flowtest", func(*ExternalIDP) (Provider, error) {
		return flowProvider{id: identity}, nil
	})
	// masterKey nil is fine: "flowtest" has no sensitiveConfigKeys, so
	// decryptConfig passes the (empty) config through untouched.
	return &Service{repo: flowRepo{idp: idp}, rdb: rdb, registry: reg}
}

// A full external-IdP portal callback — state lookup, code exchange, identity
// resolution, session mint — must stamp last_login. Regression guard for the
// bug where federated logins minted a session but never updated last_login
// (the password engine is the only OTHER caller of UpdateLastLogin).
func TestPortalCallback_StampsLastLogin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	mgr := session.NewManager(rdb, 30*time.Minute, 24*time.Hour)

	const (
		idpID    = int64(555)
		tenantID = int64(42)
		uid      = int64(7777)
	)
	idp := &ExternalIDP{ID: idpID, TenantID: tenantID, Type: "flowtest", Code: "p1", AutoCreate: true, Config: datatypes.JSON("{}")}
	identity := ExternalIdentity{ProviderType: "flowtest", ProviderID: "p1", ExternalID: "ext-1", Username: "alice"}

	svc := flowService(t, rdb, idp, identity)
	resolver := &flowResolver{userID: uid}
	spy := &stampSpy{}

	h := NewPortalHandler(PortalHandlerOpts{
		Svc:             svc,
		Resolver:        resolver,
		SessionMgr:      mgr,
		TenantID:        tenantID,
		PortalURL:       "http://portal.test",
		UpdateLastLogin: spy.stamp,
	})

	state := seedState(t, rdb, idpID, tenantID, "/apps")

	r := gin.New()
	r.GET("/callback", h.callback)

	req := ownBrowser(httptest.NewRequest(http.MethodGet, "/callback?state="+state+"&code=authcode", nil), state)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusFound {
		t.Fatalf("callback: want 302, got %d (body=%s)", w.Code, w.Body.String())
	}
	if !resolver.called {
		t.Fatal("resolver was never called — flow did not reach identity resolution")
	}
	if spy.calls != 1 {
		t.Fatalf("UpdateLastLogin: want 1 call, got %d", spy.calls)
	}
	if spy.userID != uid {
		t.Fatalf("UpdateLastLogin userID: want %d, got %d", uid, spy.userID)
	}
	// A portal session cookie proves the login actually completed.
	if len(w.Result().Cookies()) == 0 {
		t.Fatal("no session cookie set — login did not complete")
	}
}

// Same guard for the admin-console external-IdP callback. The ConsoleGate is
// satisfied (returns nil) so the flow reaches the session mint + stamp.
func TestConsoleCallback_StampsLastLogin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	mgr := session.NewManager(rdb, 30*time.Minute, 24*time.Hour)

	const (
		idpID    = int64(556)
		tenantID = int64(42)
		uid      = int64(9001)
	)
	idp := &ExternalIDP{ID: idpID, TenantID: tenantID, Type: "flowtest", Code: "p1", AutoCreate: false, Config: datatypes.JSON("{}")}
	identity := ExternalIdentity{ProviderType: "flowtest", ProviderID: "p1", ExternalID: "ext-1", Username: "adminx"}

	svc := flowService(t, rdb, idp, identity)
	resolver := &flowResolver{userID: uid}
	spy := &stampSpy{}

	h := NewConsoleHandler(ConsoleHandlerOpts{
		Svc:             svc,
		Resolver:        resolver,
		SessionMgr:      mgr,
		Gate:            func(context.Context, int64, int64) error { return nil },
		TenantID:        tenantID,
		ConsoleURL:      "http://console.test",
		UpdateLastLogin: spy.stamp,
	})

	state := seedState(t, rdb, idpID, tenantID, "/admin/")

	r := gin.New()
	r.GET("/callback", h.callback)

	req := ownBrowser(httptest.NewRequest(http.MethodGet, "/callback?state="+state+"&code=authcode", nil), state)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusFound {
		t.Fatalf("console callback: want 302, got %d (body=%s)", w.Code, w.Body.String())
	}
	if spy.calls != 1 {
		t.Fatalf("UpdateLastLogin: want 1 call, got %d", spy.calls)
	}
	if spy.userID != uid {
		t.Fatalf("UpdateLastLogin userID: want %d, got %d", uid, spy.userID)
	}
}
