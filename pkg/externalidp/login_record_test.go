package externalidp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/imkerbos/mxid/pkg/ee/registry"
	"github.com/imkerbos/mxid/pkg/session"
	"github.com/redis/go-redis/v9"
	"gorm.io/datatypes"
)

// recordSpy captures the login-history writes a federated sign-in performs.
type recordSpy struct {
	calls int
	in    *registry.LoginRecordInput
}

func (s *recordSpy) record(_ context.Context, in *registry.LoginRecordInput) {
	s.calls++
	s.in = in
}

// A completed external-IdP portal callback must append a row to the login
// history. Regression guard for the hole where a user who only ever signed in
// through an external IdP showed "no login history" — and, worse, gave
// conditional access no baseline to compare a new country / device against.
//
// auth_type must be the provider, not a generic "external": the local path
// writes "local" there, and an operator has to be able to tell the two apart.
func TestPortalCallback_WritesLoginRecord(t *testing.T) {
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
	spy := &recordSpy{}

	h := NewPortalHandler(PortalHandlerOpts{
		Svc:         svc,
		Resolver:    &flowResolver{userID: uid},
		SessionMgr:  mgr,
		TenantID:    tenantID,
		PortalURL:   "http://portal.test",
		RecordLogin: spy.record,
	})

	state := seedState(t, rdb, idpID, tenantID, "/apps")

	r := gin.New()
	r.GET("/callback", h.callback)

	req := ownBrowser(httptest.NewRequest(http.MethodGet, "/callback?state="+state+"&code=authcode", nil), state)
	req.Header.Set("User-Agent", "spy-UA")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusFound {
		t.Fatalf("callback: want 302, got %d (body=%s)", w.Code, w.Body.String())
	}
	if spy.calls != 1 {
		t.Fatalf("RecordLogin: want 1 call, got %d", spy.calls)
	}
	in := spy.in
	if in.UserID != uid {
		t.Errorf("UserID = %d, want %d", in.UserID, uid)
	}
	if in.TenantID != tenantID {
		t.Errorf("TenantID = %d, want %d", in.TenantID, tenantID)
	}
	if in.AuthType != "flowtest" {
		t.Errorf("AuthType = %q, want the provider type %q (a generic \"external\" is indistinguishable from the local path)", in.AuthType, "flowtest")
	}
	if !in.Success {
		t.Error("Success = false, want true — the login completed")
	}
	if in.Stage != "login" {
		t.Errorf("Stage = %q, want \"login\"", in.Stage)
	}
	if in.UserAgent != "spy-UA" {
		t.Errorf("UserAgent = %q, want %q", in.UserAgent, "spy-UA")
	}
}

// A handler built without the seam wired (an embedding without that seam, or a deployment
// that never registers the adapter) must complete the login rather than panic:
// login history is bookkeeping, not an authentication requirement.
func TestPortalCallback_NilRecordLoginNoPanic(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	mgr := session.NewManager(rdb, 30*time.Minute, 24*time.Hour)

	const (
		idpID    = int64(556)
		tenantID = int64(42)
		uid      = int64(7778)
	)
	idp := &ExternalIDP{ID: idpID, TenantID: tenantID, Type: "flowtest", Code: "p1", AutoCreate: true, Config: datatypes.JSON("{}")}
	identity := ExternalIdentity{ProviderType: "flowtest", ProviderID: "p1", ExternalID: "ext-2", Username: "bob"}

	h := NewPortalHandler(PortalHandlerOpts{
		Svc:        flowService(t, rdb, idp, identity),
		Resolver:   &flowResolver{userID: uid},
		SessionMgr: mgr,
		TenantID:   tenantID,
		PortalURL:  "http://portal.test",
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
	if len(w.Result().Cookies()) == 0 {
		t.Fatal("no session cookie — login did not complete without the seam")
	}
}

// riskSpy captures the conditional-access assessment a federated login runs.
type riskSpy struct {
	calls    int
	tenantID int64
	userID   int64
	cleared  bool
}

func (s *riskSpy) assess(_ *gin.Context, tenantID, userID int64, secondFactorCleared bool) {
	s.calls++
	s.tenantID, s.userID, s.cleared = tenantID, userID, secondFactorCleared
}

// A federated login must reach conditional access. Without it the device is
// never remembered, so an external-only user's device history stays empty and
// every sign-in of theirs reads as an unseen device — and a risky sign-in
// leaves no record at all.
//
// secondFactorCleared must be false on the direct callback: that path issues a
// session without any interactive challenge, so a risk signal here is one that
// nothing mitigated.
func TestPortalCallback_AssessesLoginRisk(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	mgr := session.NewManager(rdb, 30*time.Minute, 24*time.Hour)

	const (
		idpID    = int64(557)
		tenantID = int64(42)
		uid      = int64(7779)
	)
	idp := &ExternalIDP{ID: idpID, TenantID: tenantID, Type: "flowtest", Code: "p1", AutoCreate: true, Config: datatypes.JSON("{}")}
	identity := ExternalIdentity{ProviderType: "flowtest", ProviderID: "p1", ExternalID: "ext-3", Username: "carol"}

	spy := &riskSpy{}
	h := NewPortalHandler(PortalHandlerOpts{
		Svc:             flowService(t, rdb, idp, identity),
		Resolver:        &flowResolver{userID: uid},
		SessionMgr:      mgr,
		TenantID:        tenantID,
		PortalURL:       "http://portal.test",
		AssessLoginRisk: spy.assess,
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
	if spy.calls != 1 {
		t.Fatalf("AssessLoginRisk: want 1 call, got %d", spy.calls)
	}
	if spy.userID != uid || spy.tenantID != tenantID {
		t.Errorf("assessed (tenant=%d user=%d), want (%d, %d)", spy.tenantID, spy.userID, tenantID, uid)
	}
	if spy.cleared {
		t.Error("secondFactorCleared = true on a login that was never challenged — a risk signal would be treated as already mitigated and go unrecorded")
	}
}
