package portal

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/pkg/session"
)

// lastLoginSpy is a full UserQuerier that records the (userID, ip) handed to
// UpdateLastLogin so the passwordless-login tests can assert the stamp fired.
type lastLoginSpy struct {
	calledUser int64
	calledIP   string
	calls      int
}

func (s *lastLoginSpy) GetByID(_ context.Context, id int64) (*UserInfo, error) {
	return &UserInfo{ID: id, Username: "u", DisplayName: "U"}, nil
}
func (s *lastLoginSpy) GetDetail(context.Context, int64) (*UserDetail, error) {
	return &UserDetail{}, nil
}
func (s *lastLoginSpy) UpdateProfile(context.Context, int64, string, string, string) error {
	return nil
}
func (s *lastLoginSpy) UpdateAvatar(context.Context, int64, string) error           { return nil }
func (s *lastLoginSpy) ChangePassword(context.Context, int64, string, string) error { return nil }
func (s *lastLoginSpy) SetInitialPassword(context.Context, int64, string) error     { return nil }
func (s *lastLoginSpy) MarkEmailVerified(context.Context, int64) error              { return nil }
func (s *lastLoginSpy) GetEmail(context.Context, int64) (string, error)             { return "", nil }
func (s *lastLoginSpy) LookupByEmail(context.Context, int64, string) (int64, error) { return 0, nil }
func (s *lastLoginSpy) ResetPassword(context.Context, int64, string) error          { return nil }
func (s *lastLoginSpy) LookupByPhone(context.Context, int64, string) (int64, error) { return 0, nil }
func (s *lastLoginSpy) UpdateLastLogin(_ context.Context, id int64, ip string) error {
	s.calls++
	s.calledUser = id
	s.calledIP = ip
	return nil
}

// noFactor answers for an account without a second factor.
func noFactor(context.Context, string, *authn.AuthRequest, *authn.AuthResult) (*authn.LoginResponse, error) {
	return nil, nil
}

func newSessionMgr(t *testing.T) (*session.Manager, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	return session.NewManager(rdb, 30*time.Minute, 24*time.Hour), mr
}

// A successful SMS OTP login must stamp last_login_at. Passwordless logins run
// outside the password engine (which owns UpdateLastLogin in completeLogin), so
// the handler is responsible for the stamp — without it the user's "last login"
// never updates even though they logged in.
func TestSMSLogin_StampsLastLogin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mgr, _ := newSessionMgr(t)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	spy := &lastLoginSpy{}
	h := NewSMSOTPHandler(SMSOTPHandlerOpts{
		Redis:      rdb,
		Users:      spy,
		SessionMgr: mgr,
		SecondStep: noFactor,
		DefaultTID: 1,
		Logger:     zap.NewNop(),
	})

	const phone = "13800138000"
	const uid = int64(4242)
	if err := rdb.Set(context.Background(), smsOTPKeyPrefix+phone, "4242:123456", 5*time.Minute).Err(); err != nil {
		t.Fatalf("seed code: %v", err)
	}

	r := gin.New()
	r.POST("/auth/sms/login", h.login)

	body := `{"phone":"` + phone + `","code":"123456"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/sms/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("sms login: want 200, got %d (body=%s)", w.Code, w.Body.String())
	}
	if spy.calls != 1 {
		t.Fatalf("UpdateLastLogin: want 1 call, got %d", spy.calls)
	}
	if spy.calledUser != uid {
		t.Fatalf("UpdateLastLogin userID: want %d, got %d", uid, spy.calledUser)
	}
	wantLoginProof(t, mgr, uid, session.StepUpProofLoginSMS)
}

// wantLoginProof checks that the login left one session, stamped with its own
// kind of proof: the gates and the audit tell the methods apart by it.
func wantLoginProof(t *testing.T, mgr *session.Manager, uid int64, proof session.StepUpProof) {
	t.Helper()
	ss, err := mgr.ListByUser(context.Background(), session.NamespacePortal, uid)
	if err != nil || len(ss) != 1 || ss[0].StepUpProof != proof || ss[0].MFAVerifiedAt == nil {
		t.Fatalf("sessions = %+v, %v; want one with a %q proof", ss, err, proof)
	}
}

// A successful magic-link callback must stamp last_login_at, same rationale as
// the SMS path.
func TestMagicLinkCallback_StampsLastLogin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mgr, _ := newSessionMgr(t)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	spy := &lastLoginSpy{}
	h := NewMagicLinkHandler(MagicLinkHandlerOpts{
		Redis:      rdb,
		Users:      spy,
		SessionMgr: mgr,
		SecondStep: noFactor,
		DefaultTID: 1,
		PortalURL:  "http://portal.test",
		Logger:     zap.NewNop(),
	})

	const token = "magic-token-abc"
	const uid = int64(7777)
	if err := rdb.Set(context.Background(), magicLinkKeyPrefix+token, "7777:1", 10*time.Minute).Err(); err != nil {
		t.Fatalf("seed token: %v", err)
	}

	r := gin.New()
	r.GET("/auth/magic-link/callback", h.callback)

	req := httptest.NewRequest(http.MethodGet, "/auth/magic-link/callback?token="+token, nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusFound {
		t.Fatalf("magic callback: want 302, got %d (body=%s)", w.Code, w.Body.String())
	}
	if spy.calls != 1 {
		t.Fatalf("UpdateLastLogin: want 1 call, got %d", spy.calls)
	}
	if spy.calledUser != uid {
		t.Fatalf("UpdateLastLogin userID: want %d, got %d", uid, spy.calledUser)
	}
	wantLoginProof(t, mgr, uid, session.StepUpProofLoginMagicLink)
}

// Without the second-factor check wired, neither login may pass for "no factor".
func TestPasswordlessLogin_UnwiredSecondStepRefuses(t *testing.T) {
	ctx := context.Background()
	gin.SetMode(gin.TestMode)
	mgr, mr := newSessionMgr(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	r := gin.New()
	RegisterSMSOTPRoutes(r.Group(""), NewSMSOTPHandler(SMSOTPHandlerOpts{
		Redis: rdb, Users: &lastLoginSpy{}, SessionMgr: mgr, DefaultTID: 1, Logger: zap.NewNop(),
	}))
	RegisterMagicLinkRoutes(r.Group(""), NewMagicLinkHandler(MagicLinkHandlerOpts{
		Redis: rdb, Users: &lastLoginSpy{}, SessionMgr: mgr, DefaultTID: 1, Logger: zap.NewNop(),
	}))
	rdb.Set(ctx, smsOTPKeyPrefix+"1380", "42:123456", time.Minute)
	rdb.Set(ctx, magicLinkKeyPrefix+"tok", "42:1", time.Minute)
	link := httptest.NewRecorder()
	r.ServeHTTP(link, httptest.NewRequest(http.MethodGet, "/auth/magic-link/callback?token=tok", nil))
	for name, w := range map[string]*httptest.ResponseRecorder{"sms": postSMSLogin(r, "1380", "123456"), "magic link": link} {
		if w.Code != http.StatusInternalServerError || len(w.Result().Cookies()) != 0 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
	if ss, err := mgr.ListByUser(ctx, session.NamespacePortal, 42); err != nil || len(ss) != 0 {
		t.Fatalf("%d sessions, %v", len(ss), err)
	}
}
