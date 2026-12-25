package portal

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/imkerbos/mxid/pkg/ratelimit"
	"github.com/imkerbos/mxid/pkg/session"
)

// newSMSLoginTest builds an SMSOTPHandler wired with a per-phone limiter and a
// seeded code, plus a gin engine routing POST /auth/sms/login. Only the
// wrong-code / cap path is exercised, so the success-only deps (users,
// sessionMgr) can stay nil.
func newSMSLoginTest(t *testing.T, maxAttempts int) (*gin.Engine, *miniredis.Miniredis, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	lim, err := ratelimit.New(rdb, ratelimit.Config{
		Purpose: "sms_login", MaxAttempts: maxAttempts,
		Window: 5 * time.Minute, Lockout: 15 * time.Minute,
	})
	if err != nil {
		t.Fatalf("limiter: %v", err)
	}
	h := NewSMSOTPHandler(SMSOTPHandlerOpts{
		Redis:      rdb,
		DefaultTID: 1,
		Limiter:    lim,
	})
	const phone = "13800138000"
	// Seed a real code for the phone (user_id 42, code 123456).
	if err := rdb.Set(context.Background(), smsOTPKeyPrefix+phone, "42:123456", 5*time.Minute).Err(); err != nil {
		t.Fatalf("seed code: %v", err)
	}

	r := gin.New()
	r.POST("/auth/sms/login", h.login)
	return r, mr, phone
}

func postSMSLogin(r *gin.Engine, phone, code string) *httptest.ResponseRecorder {
	body := `{"phone":"` + phone + `","code":"` + code + `"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/sms/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// After maxAttempts wrong codes the phone is capped: further attempts return
// 429 instead of letting the attacker keep guessing the 6-digit code within
// its 5-min TTL.
func TestSMSLogin_PerPhoneCap(t *testing.T) {
	const maxAttempts = 5
	r, _, phone := newSMSLoginTest(t, maxAttempts)

	// maxAttempts wrong guesses. The Nth trips the lock and itself returns 429.
	for i := 0; i < maxAttempts; i++ {
		w := postSMSLogin(r, phone, "000000")
		if i < maxAttempts-1 && w.Code != http.StatusBadRequest {
			t.Fatalf("guess %d: want 400 (bad code), got %d", i, w.Code)
		}
	}

	// One more attempt is now hard-blocked by the cap.
	w := postSMSLogin(r, phone, "000000")
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("after %d wrong guesses want 429, got %d", maxAttempts, w.Code)
	}
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("429 response must carry a Retry-After header")
	}
}

// Wrong guesses below the cap return 400 (bad code), NOT 429 — the limiter
// only blocks once the threshold is crossed, so a few typos don't lock out a
// legitimate user prematurely.
func TestSMSLogin_UnderCapReturnsBadCode(t *testing.T) {
	r, _, phone := newSMSLoginTest(t, 5)
	// Two wrong guesses, both still under the cap of 5.
	postSMSLogin(r, phone, "111111")
	w := postSMSLogin(r, phone, "222222")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("wrong code under the cap must be 400, got %d", w.Code)
	}
}

// readBarrier holds every GET of an SMS code until all n requests have read it:
// the window a read-then-delete loses in. An atomic consume issues no such GET.
type readBarrier struct {
	redis.Hook
	wg *sync.WaitGroup
}

func (readBarrier) DialHook(next redis.DialHook) redis.DialHook { return next }
func (readBarrier) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (b readBarrier) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		err := next(ctx, cmd)
		if args := cmd.Args(); cmd.Name() == "get" && len(args) == 2 {
			if key, _ := args[1].(string); strings.HasPrefix(key, smsOTPKeyPrefix) {
				b.wg.Done()
				b.wg.Wait()
			}
		}
		return err
	}
}

// One code buys one session, however many requests carry it at once.
func TestSMSLogin_CodeHasOneWinner(t *testing.T) {
	const n, phone = 8, "13800138000"
	gin.SetMode(gin.TestMode)
	mgr, _ := newSessionMgr(t)
	rdb := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr(), PoolSize: n})
	if err := rdb.Set(context.Background(), smsOTPKeyPrefix+phone, "42:123456", 5*time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	var barrier sync.WaitGroup
	barrier.Add(n)
	rdb.AddHook(readBarrier{wg: &barrier})
	h := NewSMSOTPHandler(SMSOTPHandlerOpts{
		Redis: rdb, Users: resetPasswordStub{}, SessionMgr: mgr, DefaultTID: 1, Logger: zap.NewNop(), SecondStep: noFactor,
	})
	r := gin.New()
	r.POST("/auth/sms/login", h.login)

	results := make([]*httptest.ResponseRecorder, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { results[i] = postSMSLogin(r, phone, "123456") })
	}
	wg.Wait()
	won := 0
	for _, w := range results {
		if w.Code == http.StatusOK {
			won++
		} else if w.Code != http.StatusBadRequest || len(w.Result().Cookies()) != 0 {
			t.Errorf("loser: %d %s", w.Code, w.Body.String())
		}
	}
	ss, err := mgr.ListByUser(context.Background(), session.NamespacePortal, 42)
	if err != nil || won != 1 || len(ss) != 1 {
		t.Fatalf("%d winners, %d sessions, %v", won, len(ss), err)
	}
}

// A wrong code leaves the stored one usable; a right one spends it; a store
// that is down is an error of its own, not a wrong code.
func TestConsumeCode(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	h := &SMSOTPHandler{rdb: redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1})}
	for _, stored := range []string{"nocolon", "x:123456"} {
		_ = mr.Set(smsOTPKeyPrefix+"m", stored)
		if _, err := h.consumeCode(ctx, "m", "123456"); !errors.Is(err, errSMSCodeInvalid) {
			t.Errorf("malformed %q: %v", stored, err)
		}
	}
	_ = mr.Set(smsOTPKeyPrefix+"p", "42:123456")
	for _, wrong := range []string{"000000", "", "12345", "42:123456"} {
		if _, err := h.consumeCode(ctx, "p", wrong); !errors.Is(err, errSMSCodeInvalid) {
			t.Errorf("%q: %v", wrong, err)
		}
	}
	if id, err := h.consumeCode(ctx, "p", "123456"); err != nil || id != 42 {
		t.Fatalf("right code after wrong ones: %d %v", id, err)
	}
	if _, err := h.consumeCode(ctx, "p", "123456"); !errors.Is(err, errSMSCodeInvalid) {
		t.Fatalf("spent code: %v", err)
	}
	mr.Close()
	if _, err := h.consumeCode(ctx, "p", "123456"); err == nil || errors.Is(err, errSMSCodeInvalid) {
		t.Fatalf("store down: %v", err)
	}
}
