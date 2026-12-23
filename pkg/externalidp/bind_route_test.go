package externalidp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"gorm.io/datatypes"

	"github.com/imkerbos/mxid/pkg/auditctx"
	"github.com/imkerbos/mxid/pkg/ee/registry"
)

// bindSpy is a registry.BindIdentityFunc that records how it was called, so a
// test can assert whether the security-critical branch reached it at all.
type bindSpy struct {
	calls int
	got   *registry.BindIdentityInput
	err   error
}

func (s *bindSpy) Bind(_ context.Context, in *registry.BindIdentityInput) error {
	s.calls++
	s.got = in
	return s.err
}

func stepUpAlways(*gin.Context, int64) bool { return true }
func stepUpNever(*gin.Context, int64) bool  { return false }

// withActor injects an auditctx actor onto the request context, standing in
// for what OptionalAuthMiddleware (or AuthMiddleware) would have resolved
// from a real session cookie before the handler runs.
func withActor(actor auditctx.Actor) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Request = c.Request.WithContext(auditctx.With(c.Request.Context(), actor))
		c.Next()
	}
}

func decodeResp(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode response body %q: %v", w.Body.String(), err)
	}
	return m
}

// ---- startBind: requires a session ----

// No session at all (auditctx never stamped, e.g. OptionalAuthMiddleware saw
// no cookie) must refuse with 401, never fall through to StartBind. This is
// controller ruling #3: the start route requires an authenticated session.
func TestStartBind_NoSession_Refuses(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	idp := &ExternalIDP{ID: 1, TenantID: 42, Type: "bindtest", Code: "b1", Status: StatusEnabled, Config: datatypes.JSON("{}")}
	provider := &capturingProvider{identity: ExternalIdentity{ProviderType: "bindtest", ProviderID: "b1"}}
	svc := bindStateService(t, rdb, idp, provider)
	spy := &bindSpy{}

	h := NewPortalHandler(PortalHandlerOpts{
		Svc:          svc,
		SessionMgr:   nil,
		TenantID:     42,
		PortalURL:    "http://portal.test",
		BindIdentity: spy.Bind,
		StepUpFresh:  stepUpAlways,
	})

	r := gin.New()
	// NOTE: no withActor middleware — this is the "no session" case.
	r.POST("/bind/:idpCode", h.startBind)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/bind/b1", nil))

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d (body=%s)", w.Code, w.Body.String())
	}
	if provider.lastState != "" {
		t.Fatal("StartBind ran (provider saw a state) despite no session — must refuse before calling it")
	}
}

// A session that has NOT recently passed MFA must refuse with a step-up code,
// never starting the round-trip.
func TestStartBind_NoStepUp_Refuses(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	idp := &ExternalIDP{ID: 2, TenantID: 42, Type: "bindtest", Code: "b2", Status: StatusEnabled, Config: datatypes.JSON("{}")}
	provider := &capturingProvider{identity: ExternalIdentity{ProviderType: "bindtest", ProviderID: "b2"}}
	svc := bindStateService(t, rdb, idp, provider)

	h := NewPortalHandler(PortalHandlerOpts{
		Svc:         svc,
		TenantID:    42,
		PortalURL:   "http://portal.test",
		StepUpFresh: stepUpNever,
	})

	r := gin.New()
	r.POST("/bind/:idpCode", withActor(auditctx.Actor{ActorID: 999, TenantID: 42}), h.startBind)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/bind/b2", nil))

	if w.Code != http.StatusForbidden {
		t.Fatalf("want 403, got %d (body=%s)", w.Code, w.Body.String())
	}
	if provider.lastState != "" {
		t.Fatal("StartBind ran despite a stale step-up — must refuse before calling it")
	}
}

// The happy path: an authenticated, step-up-fresh caller gets back a JSON
// authorize_url (not a 302 — this is a POST, the SPA navigates itself), and
// the user id threaded into StartBind is the CALLER's, from the session —
// never anything the request body/query could have supplied (there is
// nothing to supply: startBind reads no user id from the request at all).
func TestStartBind_Success_ReturnsAuthorizeURLAsJSON(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	const callerUserID, tenantID = int64(555), int64(42)
	idp := &ExternalIDP{ID: 3, TenantID: tenantID, Type: "bindtest", Code: "b3", Status: StatusEnabled, Config: datatypes.JSON("{}")}
	provider := &capturingProvider{identity: ExternalIdentity{ProviderType: "bindtest", ProviderID: "b3", ExternalID: "ext-3"}}
	svc := bindStateService(t, rdb, idp, provider)

	h := NewPortalHandler(PortalHandlerOpts{
		Svc:          svc,
		TenantID:     tenantID,
		PortalURL:    "http://portal.test",
		StepUpFresh:  stepUpAlways,
		BindIdentity: (&bindSpy{}).Bind,
	})

	r := gin.New()
	r.POST("/bind/:idpCode", withActor(auditctx.Actor{ActorID: callerUserID, TenantID: tenantID}), h.startBind)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/bind/b3", nil))

	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d (body=%s)", w.Code, w.Body.String())
	}
	body := decodeResp(t, w)
	data, _ := body["data"].(map[string]any)
	authURL, _ := data["authorize_url"].(string)
	if authURL == "" || !strings.Contains(authURL, "state=") {
		t.Fatalf("expected authorize_url with a state param in JSON body, got %v", body)
	}
	if provider.lastState == "" {
		t.Fatal("StartBind never reached the provider")
	}

	// The answer is an XHR's, and it still has to leave the secret that ties the
	// callback to this browser.
	ck := pendingCookieIn(w, startCookieName(provider.lastState))
	if ck == nil {
		t.Fatalf("no start cookie: %v", w.Result().Cookies())
	}
	bindSecret := ck.Value

	// Confirm the bind user id that made it into Redis state is the CALLER's,
	// by round-tripping the captured state through FinishLogin.
	_, _, _, gotBindUserID, err := svc.FinishLogin(context.Background(), provider.lastState, "authcode", bindSecret)
	if err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}
	if gotBindUserID != callerUserID {
		t.Fatalf("bind user id in state: want %d (the caller), got %d", callerUserID, gotBindUserID)
	}
}

// ---- callback: bind branch must refuse on any session mismatch ----

// seedBindState seeds a Redis state entry with BindUserID set, mirroring what
// StartBind persists, and returns the token — used to drive FinishLogin's
// bind branch directly without a full StartBind round-trip when the test only
// cares about the callback's session-matching behaviour.
func seedBindState(t *testing.T, rdb *redis.Client, idpID, tenantID, bindUserID int64, finalURL string) string {
	t.Helper()
	const state = "bind-cb-state-token"
	raw, err := json.Marshal(stateEntry{
		IdpID:          idpID,
		TenantID:       tenantID,
		RedirectURI:    "http://backend.test/callback",
		FinalReturnURL: finalURL,
		BrowserHash:    browserHash(flowBrowserSecret),
		BindUserID:     bindUserID,
	})
	if err != nil {
		t.Fatalf("marshal bind state: %v", err)
	}
	if err := rdb.Set(context.Background(), statePrefix+state, raw, stateTTL).Err(); err != nil {
		t.Fatalf("seed bind state: %v", err)
	}
	return state
}

// The property this whole task exists to enforce: a bind callback whose state
// user does NOT match the live session's user must refuse — not bind, not
// 500, a clean redirect with a distinguishable reason — and MUST NOT call
// bindIdentity. Without this check, an attacker starts a bind for their own
// account, sends the resulting callback link to a victim, and the victim's
// own (correctly authenticated) session would otherwise complete the bind for
// the attacker's external identity.
func TestPortalCallback_Bind_SessionMismatch_Refuses(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	const (
		idpID         = int64(700)
		tenantID      = int64(42)
		stateBindUser = int64(1001) // the attacker's account, captured at StartBind
		sessionUserID = int64(2002) // the victim's LIVE session at callback time
	)
	idp := &ExternalIDP{ID: idpID, TenantID: tenantID, Type: "flowtest", Code: "p1", Config: datatypes.JSON("{}")}
	identity := ExternalIdentity{ProviderType: "flowtest", ProviderID: "p1", ExternalID: "ext-1"}
	svc := flowService(t, rdb, idp, identity)
	spy := &bindSpy{}

	h := NewPortalHandler(PortalHandlerOpts{
		Svc:          svc,
		SessionMgr:   nil,
		TenantID:     tenantID,
		PortalURL:    "http://portal.test",
		BindIdentity: spy.Bind,
	})

	state := seedBindState(t, rdb, idpID, tenantID, stateBindUser, "http://portal.test/security")
	r := gin.New()
	r.GET("/callback", withActor(auditctx.Actor{ActorID: sessionUserID, TenantID: tenantID}), h.callback)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, ownBrowser(httptest.NewRequest(http.MethodGet, "/callback?state="+state+"&code=authcode", nil), state))

	if w.Code != http.StatusFound {
		t.Fatalf("want 302, got %d (body=%s)", w.Code, w.Body.String())
	}
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "reason=bind_session_mismatch") {
		t.Fatalf("expected a bind_session_mismatch redirect, got %s", loc)
	}
	if spy.calls != 0 {
		t.Fatalf("bindIdentity called %d time(s) on a session mismatch — must never run", spy.calls)
	}
}

// The other half of the same property: a bind callback opened with NO session
// at all (cookie missing/expired — OptionalAuthMiddleware resolved nothing)
// must refuse identically, not treat a zero session id as "somehow matches".
func TestPortalCallback_Bind_NoSession_Refuses(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	const (
		idpID         = int64(701)
		tenantID      = int64(42)
		stateBindUser = int64(1002)
	)
	idp := &ExternalIDP{ID: idpID, TenantID: tenantID, Type: "flowtest", Code: "p1", Config: datatypes.JSON("{}")}
	identity := ExternalIdentity{ProviderType: "flowtest", ProviderID: "p1", ExternalID: "ext-1"}
	svc := flowService(t, rdb, idp, identity)
	spy := &bindSpy{}

	h := NewPortalHandler(PortalHandlerOpts{
		Svc:          svc,
		TenantID:     tenantID,
		PortalURL:    "http://portal.test",
		BindIdentity: spy.Bind,
	})

	state := seedBindState(t, rdb, idpID, tenantID, stateBindUser, "http://portal.test/security")
	r := gin.New()
	// NOTE: no withActor — nobody is signed in on this browser at all.
	r.GET("/callback", h.callback)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, ownBrowser(httptest.NewRequest(http.MethodGet, "/callback?state="+state+"&code=authcode", nil), state))

	if w.Code != http.StatusFound {
		t.Fatalf("want 302, got %d (body=%s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Header().Get("Location"), "reason=bind_session_mismatch") {
		t.Fatalf("expected a bind_session_mismatch redirect, got %s", w.Header().Get("Location"))
	}
	if spy.calls != 0 {
		t.Fatalf("bindIdentity called %d time(s) with no session — must never run", spy.calls)
	}
}

// The happy path: session user equals the state's bind user id → bindIdentity
// runs with the right fields and the browser lands on finalURL?bind=ok.
func TestPortalCallback_Bind_MatchingSession_Binds(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	const (
		idpID    = int64(702)
		tenantID = int64(42)
		userID   = int64(3003)
	)
	idp := &ExternalIDP{ID: idpID, TenantID: tenantID, Type: "flowtest", Code: "p1", Config: datatypes.JSON("{}")}
	identity := ExternalIdentity{ProviderType: "flowtest", ProviderID: "p1", ExternalID: "ext-42", DisplayName: "Alice"}
	svc := flowService(t, rdb, idp, identity)
	spy := &bindSpy{}

	h := NewPortalHandler(PortalHandlerOpts{
		Svc:          svc,
		TenantID:     tenantID,
		PortalURL:    "http://portal.test",
		BindIdentity: spy.Bind,
	})

	state := seedBindState(t, rdb, idpID, tenantID, userID, "http://portal.test/security")
	r := gin.New()
	r.GET("/callback", withActor(auditctx.Actor{ActorID: userID, TenantID: tenantID}), h.callback)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, ownBrowser(httptest.NewRequest(http.MethodGet, "/callback?state="+state+"&code=authcode", nil), state))

	if w.Code != http.StatusFound {
		t.Fatalf("want 302, got %d (body=%s)", w.Code, w.Body.String())
	}
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "http://portal.test/security?bind=ok") {
		t.Fatalf("expected redirect to finalURL?bind=ok, got %s", loc)
	}
	if spy.calls != 1 {
		t.Fatalf("bindIdentity: want 1 call, got %d", spy.calls)
	}
	if spy.got.UserID != userID {
		t.Fatalf("bindIdentity UserID: want %d, got %d", userID, spy.got.UserID)
	}
	if spy.got.TenantID != tenantID || spy.got.ExternalID != "ext-42" || spy.got.DisplayName != "Alice" {
		t.Fatalf("bindIdentity input mismatch: %+v", spy.got)
	}
}
