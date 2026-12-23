package cas

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/imkerbos/mxid/internal/protocol/resolver"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/session"
	"github.com/imkerbos/mxid/pkg/ssoflow"
)

// stubAccess is a scripted AccessChecker that records the subject it was asked
// about.
type stubAccess struct {
	allowed bool
	reason  string
	err     error

	calls                   int
	userID, appID, tenantID int64
}

func (s *stubAccess) CheckAppAccess(_ context.Context, userID, appID, tenantID int64) (bool, string, error) {
	s.calls++
	s.userID, s.appID, s.tenantID = userID, appID, tenantID
	return s.allowed, s.reason, s.err
}

const accessTestService = "https://app.example/cb"

// accessEnv is the CAS module built through Register, the way app/run.go does,
// with a signed-in portal user (id 5, tenant 1) and one app (id 9).
type accessEnv struct {
	engine *gin.Engine
	rdb    *redis.Client
	module *Module
	sid    string
}

func newAccessEnv(t *testing.T, access AccessChecker) *accessEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	rdb := miniredisClient(t)
	sess, err := session.NewManager(rdb, time.Hour, 12*time.Hour).
		Create(context.Background(), session.NamespacePortal, 5, 1, "192.0.2.1", "ua", "pwd")
	if err != nil {
		t.Fatalf("Create session: %v", err)
	}
	engine := gin.New()
	module := Register(engine.Group("/protocol"), "https://idp.example", "https://portal.example", rdb,
		stubAppResolver{app: casAppConfig(9, true, accessTestService)},
		stubIdentityResolver{info: &resolver.IdentityInfo{ID: 5, TenantID: 1, Username: "alice"}},
		resolver.NewSessionResolver(rdb), nil, nil, access, zap.NewNop())
	return &accessEnv{engine: engine, rdb: rdb, module: module, sid: sess.ID}
}

func (e *accessEnv) login(extraQuery string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet,
		"/protocol/cas/app1/login?service="+url.QueryEscape(accessTestService)+extraQuery, nil)
	req.AddCookie(&http.Cookie{Name: "mxid_portal_sid", Value: e.sid})
	e.engine.ServeHTTP(w, req)
	return w
}

func (e *accessEnv) ticketCount(t *testing.T) int {
	t.Helper()
	keys, err := e.rdb.Keys(context.Background(), ticketPrefix+"*").Result()
	if err != nil {
		t.Fatalf("list tickets: %v", err)
	}
	return len(keys)
}

func (e *accessEnv) mintConfirm(t *testing.T) string {
	t.Helper()
	tok, err := ssoflow.NewConfirmStore(e.rdb).Issue(context.Background(), 5, 9)
	if err != nil {
		t.Fatalf("mint confirmation: %v", err)
	}
	return tok
}

func TestCASLogin_AccessAllowed_IssuesTicket(t *testing.T) {
	for _, tc := range []struct {
		name  string
		query func(*testing.T, *accessEnv) string
	}{
		{"portal launch", func(*testing.T, *accessEnv) string { return "&idp_initiated=1" }},
		{"service initiated", func(t *testing.T, e *accessEnv) string { return "&sso_confirm=" + e.mintConfirm(t) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			access := &stubAccess{allowed: true}
			e := newAccessEnv(t, access)
			w := e.login(tc.query(t, e))
			if w.Code != http.StatusFound || !strings.HasPrefix(w.Header().Get("Location"), accessTestService+"?ticket=ST-") {
				t.Fatalf("status=%d location=%q, want a ticket redirect", w.Code, w.Header().Get("Location"))
			}
			if e.ticketCount(t) != 1 {
				t.Fatalf("tickets = %d, want 1", e.ticketCount(t))
			}
			if access.userID != 5 || access.appID != 9 || access.tenantID != 1 {
				t.Fatalf("checked user=%d app=%d tenant=%d, want 5/9/1", access.userID, access.appID, access.tenantID)
			}
		})
	}
}

// Every way of not getting an explicit allow is a denial, on both login paths:
// 403, no redirect, no ticket, and the one-time confirmation left unspent.
func TestCASLogin_AccessNotAllowed_IssuesNoTicket(t *testing.T) {
	decisions := []struct {
		name   string
		access AccessChecker
	}{
		{"no matching rule", &stubAccess{reason: "no-rule-matched"}},
		{"matching deny rule", &stubAccess{reason: "deny:group:777"}},
		// allowed is set as well, so ignoring the error would let it through.
		{"checker error", &stubAccess{allowed: true, err: errors.New("policy store down")}},
		{"checker not wired", nil},
	}
	for _, d := range decisions {
		t.Run(d.name+"/portal launch", func(t *testing.T) {
			e := newAccessEnv(t, d.access)
			assertAccessDenied(t, e, e.login("&idp_initiated=1"))
		})
		t.Run(d.name+"/service initiated", func(t *testing.T) {
			e := newAccessEnv(t, d.access)
			tok := e.mintConfirm(t)
			assertAccessDenied(t, e, e.login("&sso_confirm="+tok))
			if !ssoflow.NewConfirmStore(e.rdb).Consume(context.Background(), tok, 5, 9) {
				t.Fatal("a denied login spent the one-time confirmation")
			}
		})
		t.Run(d.name+"/service initiated without confirmation", func(t *testing.T) {
			e := newAccessEnv(t, d.access)
			assertAccessDenied(t, e, e.login(""))
		})
	}
}

func assertAccessDenied(t *testing.T, e *accessEnv, w *httptest.ResponseRecorder) {
	t.Helper()
	if n := e.ticketCount(t); n != 0 {
		t.Fatalf("%d tickets in the store after a denied login", n)
	}
	if loc := w.Header().Get("Location"); loc != "" {
		t.Fatalf("denied login redirected to %q", loc)
	}
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body=%s)", w.Code, w.Body.String())
	}
	var body struct {
		Code int `json:"code"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Code != errcode.NumAccessDenied {
		t.Fatalf("error code = %d (err=%v), want %d", body.Code, err, errcode.NumAccessDenied)
	}
	for _, leak := range []string{"777", "policy store down", "app.example"} {
		if strings.Contains(w.Body.String(), leak) {
			t.Fatalf("denial body discloses %q: %s", leak, w.Body.String())
		}
	}
}

// A proxy-granting ticket outlives the login that produced it, so /proxy asks
// the policy each time.
func TestProxy_AccessPolicyEnforced(t *testing.T) {
	for _, tc := range []struct {
		name   string
		access AccessChecker
		want   bool
	}{
		{"allowed", &stubAccess{allowed: true}, true},
		{"denied by policy", &stubAccess{reason: "deny:group:777"}, false},
		{"checker error", &stubAccess{allowed: true, err: errors.New("policy store down")}, false},
		{"checker not wired", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newAccessEnv(t, tc.access)
			pgt, err := e.module.Store.CreatePGT(context.Background(), 5, 1, 9, "alice", accessTestService, nil, 3600)
			if err != nil {
				t.Fatalf("CreatePGT: %v", err)
			}
			w := httptest.NewRecorder()
			e.engine.ServeHTTP(w, httptest.NewRequest(http.MethodGet,
				"/protocol/cas/app1/proxy?pgt="+pgt.PGT+"&targetService="+url.QueryEscape(accessTestService), nil))
			got := strings.Contains(w.Body.String(), "PT-")
			if got != tc.want || (e.ticketCount(t) == 1) != tc.want {
				t.Fatalf("proxy ticket issued = %v, tickets = %d, want issued %v: %s",
					got, e.ticketCount(t), tc.want, w.Body.String())
			}
			if !tc.want && !strings.Contains(w.Body.String(), `code="UNAUTHORIZED_SERVICE"`) {
				t.Fatalf("want UNAUTHORIZED_SERVICE, got: %s", w.Body.String())
			}
			if s, ok := tc.access.(*stubAccess); ok && (s.userID != 5 || s.appID != 9 || s.tenantID != 1) {
				t.Fatalf("checked user=%d app=%d tenant=%d, want 5/9/1", s.userID, s.appID, s.tenantID)
			}
		})
	}
}
