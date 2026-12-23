package authn

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/pkg/session"
)

func (e *portalStepUpEnv) proof(t *testing.T, ns, sid string) session.StepUpProof {
	t.Helper()
	s, err := e.mgr.Get(context.Background(), ns, sid)
	if err != nil || s == nil {
		t.Fatalf("session: %v %v", s, err)
	}
	if (s.MFAVerifiedAt == nil) != (s.StepUpProof == "") {
		t.Fatalf("stamp %v with proof %q", s.MFAVerifiedAt, s.StepUpProof)
	}
	return s.StepUpProof
}

// Each step-up records what was actually proved.
func TestStepUpRecordsTheProofUsed(t *testing.T) {
	for _, tc := range []struct {
		name string
		totp bool
		pk   *stubPasskeys
		path string
		body string
		want session.StepUpProof
	}{
		{"password", false, nil, "/step-up", `{"password":"Sup3rSecret!"}`, session.StepUpProofPassword},
		{"totp", true, nil, "/step-up", `{"code":"123456"}`, session.StepUpProofFactor},
		{"backup code on a passkey account", false, &stubPasskeys{has: true, available: true}, "/step-up", `{"code":"abcd-efgh"}`, session.StepUpProofFactor},
		{"passkey", false, &stubPasskeys{has: true, available: true}, "/step-up/webauthn/finish", `{"ceremony":"c","credential":{}}`, session.StepUpProofFactor},
	} {
		env := newPasskeyEnv(t, tc.totp, tc.pk)
		env.mfa.backup = "abcd-efgh"
		if w := env.route(http.MethodPost, tc.path, tc.body); w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", tc.name, w.Code, w.Body.String())
		}
		if got := env.proof(t, session.NamespacePortal, env.sid); got != tc.want {
			t.Errorf("%s: proof = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A password login leaves a login proof, so forced enrolment right after it
// asks for nothing more, and no step-up window. No other first factor may: it
// is not the password.
func TestPasswordLoginStampsALoginProof(t *testing.T) {
	ctx := context.Background()
	env := newPortalStepUpEnv(t, "Sup3rSecret!", false)
	login := func(authType string) string {
		resp, err := env.engine.completeLogin(ctx, session.NamespacePortal,
			&AuthRequest{TenantID: 1, AuthType: authType}, &AuthResult{UserID: 1, Username: "alice", Status: AuthSuccess}, "password")
		if err != nil {
			t.Fatal(err)
		}
		return resp.SessionID
	}
	if got := env.proof(t, session.NamespacePortal, login(LocalProviderType)); got != session.StepUpProofLoginPassword {
		t.Fatalf("local login proof = %q", got)
	}
	if got := env.proof(t, session.NamespacePortal, login("sms")); got != "" {
		t.Fatalf("sms login proof = %q, want none", got)
	}
}

// A session derived through SSO has exactly its source's freshness: none from
// a stale source, the same moment and kind from a proved one.
func TestSSOInheritsTheSourceProof(t *testing.T) {
	ctx := context.Background()
	h, sm := newTestHandler(t, true)
	derive := func(src *session.Session) *session.Session {
		w := doSSOWithCookie(t, h, CookiePortal, src.ID)
		for _, ck := range w.Result().Cookies() {
			if ck.Name == CookieConsole {
				s, err := sm.Get(ctx, session.NamespaceConsole, ck.Value)
				if err != nil || s == nil {
					t.Fatalf("derived session: %v", err)
				}
				return s
			}
		}
		t.Fatalf("sso: %d %s", w.Code, w.Body.String())
		return nil
	}
	src, err := sm.Create(ctx, session.NamespacePortal, 42, 1, "ip", "ua", LocalProviderType)
	if err != nil {
		t.Fatal(err)
	}
	if d := derive(src); d.MFAVerifiedAt != nil || d.StepUpProof != "" {
		t.Fatalf("a stale source gave freshness: %v %q", d.MFAVerifiedAt, d.StepUpProof)
	}
	if err := sm.MarkPasswordVerified(ctx, session.NamespacePortal, src.ID); err != nil {
		t.Fatal(err)
	}
	src, _ = sm.Get(ctx, session.NamespacePortal, src.ID)
	d := derive(src)
	if d.StepUpProof != session.StepUpProofPassword || !d.MFAVerifiedAt.Equal(*src.MFAVerifiedAt) {
		t.Fatalf("derived %v %q from %v %q", d.MFAVerifiedAt, d.StepUpProof, src.MFAVerifiedAt, src.StepUpProof)
	}
}

// The console middleware and the shared checker refuse a password proof once
// the account holds a factor; the checker also refuses on a failed lookup.
func TestStepUpGatesRefuseAPasswordProofWithAFactor(t *testing.T) {
	ctx := context.Background()
	e := newStepUpEnv(t)
	e.mode, e.hasMFA = "all", true
	if err := e.mgr.MarkPasswordVerified(ctx, session.NamespaceConsole, e.sid); err != nil {
		t.Fatal(err)
	}
	if got := e.do("DELETE", "/api/v1/console/users/1").Code; got != http.StatusForbidden {
		t.Fatalf("middleware on a password proof: %d", got)
	}

	var lookupErr error
	checker := NewStepUpChecker(StepUpDeps{
		SessionMgr: e.mgr,
		Policy:     func(context.Context, int64) (string, time.Duration) { return "off", time.Hour },
		HasMFA:     func(context.Context, int64) (bool, error) { return e.hasMFA, lookupErr },
	})
	fresh := func() bool {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
		c.Set(CtxUserID, int64(1))
		c.Set(CtxSessionID, e.sid)
		return checker.Fresh(c, 1)
	}
	if fresh() {
		t.Fatal("checker accepted a password proof on an account with a factor")
	}
	e.hasMFA = false
	if !fresh() {
		t.Fatal("checker refused a password proof on a factor-less account")
	}
	// What this checker answers is what identity binding, JIT approval and the
	// enterprise features see: the password typed at login is no step-up.
	if err := e.mgr.MarkLoginPasswordVerified(ctx, session.NamespaceConsole, e.sid); err != nil {
		t.Fatal(err)
	}
	if fresh() {
		t.Fatal("checker accepted the login password as a step-up")
	}
	if err := e.mgr.MarkMFAVerified(ctx, session.NamespaceConsole, e.sid); err != nil {
		t.Fatal(err)
	}
	e.hasMFA = true
	if !fresh() {
		t.Fatal("checker refused a factor proof")
	}
	lookupErr = errors.New("db down")
	if fresh() {
		t.Fatal("checker read a failed factor lookup as an answer")
	}
}

// The self gate cannot tell whose account a request is on without a caller: no
// identity, and the zero one, are refused, even aimed at user 0 and even if the
// session is fresh.
func TestSelfGateRefusesAnUnknownCaller(t *testing.T) {
	fresh := func(*gin.Context) bool { return true }
	for _, tc := range []struct {
		name           string
		caller, target int64
		set, ok        bool
	}{
		{"no caller", 0, 5, false, false},
		{"caller 0, someone else", 0, 5, true, false},
		{"caller 0, target 0", 0, 0, true, false},
		{"known caller", 4, 5, true, true},
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodDelete, "/", nil)
		if tc.set {
			c.Set(CtxUserID, tc.caller)
		}
		if got := RequireFreshStepUpOnSelf(c, tc.target, fresh); got != tc.ok || (!tc.ok && w.Code != http.StatusUnauthorized) {
			t.Errorf("%s: allowed=%v %d", tc.name, got, w.Code)
		}
	}
}
