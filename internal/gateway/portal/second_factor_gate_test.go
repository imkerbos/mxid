package portal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"

	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/internal/domain/user"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/event"
)

// countingMFAQuerier records which writes reached the factor store.
type countingMFAQuerier struct {
	totp      bool
	listErr   error
	verifyErr error
	generated int
	setups    int
	verifies  int
	activates int
	deletes   int
	// sids are the sessions enrolment was asked for.
	sids        []string
	activateErr error
	deleteErr   error
}

func (q *countingMFAQuerier) ListMFA(context.Context, int64) ([]*MFAInfo, error) {
	if q.listErr != nil {
		return nil, q.listErr
	}
	if q.totp {
		return []*MFAInfo{{Type: "totp", Verified: true}}, nil
	}
	return []*MFAInfo{}, nil
}
func (q *countingMFAQuerier) SetupTOTP(_ context.Context, _ int64, sid string) (string, string, error) {
	q.setups++
	q.sids = append(q.sids, sid)
	return "SECRET", "otpauth://totp/x", nil
}
func (q *countingMFAQuerier) VerifyTOTP(context.Context, int64, string) error {
	q.verifies++
	return q.verifyErr
}
func (q *countingMFAQuerier) ActivateTOTP(_ context.Context, _ int64, sid, _ string) error {
	q.activates++
	q.sids = append(q.sids, sid)
	return q.activateErr
}
func (q *countingMFAQuerier) DeleteTOTP(context.Context, int64) error {
	q.deletes++
	return q.deleteErr
}
func (q *countingMFAQuerier) GenerateBackupCodes(context.Context, int64) ([]string, error) {
	q.generated++
	return []string{"AAAA-BBBB"}, nil
}
func (q *countingMFAQuerier) CountBackupCodes(context.Context, int64) (int, error) { return 0, nil }

type gateEnv struct {
	h     *SecurityHandler
	mfa   *countingMFAQuerier
	sess  *stubSessionQuerier
	users *recordingUserQuerier
	// enrolPending is the session's mandatory-enrolment flag.
	enrolPending bool
}

// newGateEnv builds the handler for an account holding the given factors.
// passkey is what the injected engine HasMFA adds on top of TOTP.
func newGateEnv(totp, passkey, fresh bool) *gateEnv {
	env := &gateEnv{
		mfa:   &countingMFAQuerier{totp: totp},
		sess:  &stubSessionQuerier{fresh: fresh},
		users: &recordingUserQuerier{},
	}
	env.h = &SecurityHandler{
		namespace:      "portal",
		userQuerier:    env.users,
		sessionQuerier: env.sess,
		mfaQuerier:     env.mfa,
		stepUpWindowFn: func() time.Duration { return 5 * time.Minute },
	}
	env.h.SetHasMFA(func(context.Context, int64) (bool, error) { return totp || passkey, nil })
	return env
}

func (e *gateEnv) do(method, path, body string) *httptest.ResponseRecorder {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set(authn.CtxUserID, int64(7))
		c.Set(authn.CtxSessionID, "sess-1")
		c.Set(authn.CtxMFAEnrollPending, e.enrolPending)
		c.Next()
	})
	RegisterSecurityRoutes(r.Group(""), e.h)
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func bodyCode(t *testing.T, w *httptest.ResponseRecorder) int {
	t.Helper()
	var b struct {
		Code int `json:"code"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		t.Fatalf("body %q: %v", w.Body.String(), err)
	}
	return b.Code
}

func wantStepUp(t *testing.T, what string, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusForbidden || bodyCode(t, w) != errcode.NumStepUpRequiredNum {
		t.Fatalf("%s: %d %s, want 403 step_up_required", what, w.Code, w.Body.String())
	}
}

// A stolen session on a passkey-only account must not be able to mint itself
// a second factor: neither backup codes (which answer login MFA and step-up)
// nor an attacker's TOTP. The whole chain, as it would be tried in order.
func TestPasskeyOnlyStaleSessionCannotMintAFactor(t *testing.T) {
	env := newGateEnv(false, true, false)

	wantStepUp(t, "regenerate backup codes", env.do(http.MethodPost, "/security/mfa/backup-codes", `{}`))
	// A TOTP code in the body is no proof for an account without TOTP.
	wantStepUp(t, "regenerate with a body code", env.do(http.MethodPost, "/security/mfa/backup-codes", `{"totp_code":"123456"}`))
	if env.mfa.generated != 0 {
		t.Fatal("backup codes were minted without a step-up")
	}
	wantStepUp(t, "enrol TOTP (setup)", env.do(http.MethodPost, "/security/mfa/totp/setup", ``))
	wantStepUp(t, "enrol TOTP (verify)", env.do(http.MethodPost, "/security/mfa/totp/verify", `{"code":"123456"}`))
	if env.mfa.setups != 0 || env.mfa.verifies != 0 || env.mfa.activates != 0 {
		t.Fatalf("TOTP enrolment reached the store (setup %d, verify %d, activate %d)", env.mfa.setups, env.mfa.verifies, env.mfa.activates)
	}

	// After a step-up (any factor) the same requests go through.
	env.sess.fresh = true
	if w := env.do(http.MethodPost, "/security/mfa/backup-codes", `{}`); w.Code != http.StatusOK || env.mfa.generated != 1 {
		t.Fatalf("regenerate after step-up: %d %s", w.Code, w.Body.String())
	}
	if w := env.do(http.MethodPost, "/security/mfa/totp/setup", ``); w.Code != http.StatusOK {
		t.Fatalf("setup after step-up: %d %s", w.Code, w.Body.String())
	}
	if w := env.do(http.MethodPost, "/security/mfa/totp/verify", `{"code":"123456"}`); w.Code != http.StatusOK {
		t.Fatalf("verify after step-up: %d %s", w.Code, w.Body.String())
	}
}

// A TOTP account keeps today's contract: the code in the body is the proof.
func TestTOTPAccountKeepsTheBodyCodeContract(t *testing.T) {
	env := newGateEnv(true, false, false)
	w := env.do(http.MethodPost, "/security/mfa/backup-codes", `{}`)
	if w.Code != http.StatusBadRequest || bodyCode(t, w) != errcode.NumTOTPRequired {
		t.Fatalf("no code: %d %s", w.Code, w.Body.String())
	}
	env.mfa.verifyErr = errors.New("bad code")
	w = env.do(http.MethodPost, "/security/mfa/backup-codes", `{"totp_code":"000000"}`)
	if w.Code != http.StatusBadRequest || bodyCode(t, w) != errcode.NumInvalidCode || env.mfa.generated != 0 {
		t.Fatalf("wrong code: %d %s", w.Code, w.Body.String())
	}
	env.mfa.verifyErr = nil
	if w := env.do(http.MethodPost, "/security/mfa/backup-codes", `{"totp_code":"123456"}`); w.Code != http.StatusOK || env.mfa.generated != 1 {
		t.Fatalf("good code: %d %s", w.Code, w.Body.String())
	}
	// Re-verifying the existing TOTP is itself a code check, never step-up gated.
	if w := env.do(http.MethodPost, "/security/mfa/totp/verify", `{"code":"123456"}`); w.Code != http.StatusOK {
		t.Fatalf("re-verify: %d %s", w.Code, w.Body.String())
	}
	// TOTP + passkey: the TOTP code still works.
	both := newGateEnv(true, true, false)
	if w := both.do(http.MethodPost, "/security/mfa/backup-codes", `{"totp_code":"123456"}`); w.Code != http.StatusOK {
		t.Fatalf("totp+passkey with code: %d %s", w.Code, w.Body.String())
	}
}

// Enrolling the FIRST factor: a stale session on an account with a password
// must step up with it, at setup and again at verify. The enrolment never
// opens the sudo window by itself.
func TestFirstTOTPNeedsAPasswordStepUp(t *testing.T) {
	enrol := []struct{ path, body string }{
		{"/security/mfa/totp/setup", ``},
		{"/security/mfa/totp/verify", `{"code":"123456"}`},
	}
	hasPassword := func(has bool, err error) func(context.Context, int64, int64) (bool, error) {
		return func(context.Context, int64, int64) (bool, error) { return has, err }
	}

	stale := newGateEnv(false, false, false)
	stale.h.SetHasLocalPassword(hasPassword(true, nil))
	for _, tc := range enrol {
		wantStepUp(t, tc.path, stale.do(http.MethodPost, tc.path, tc.body))
	}
	// The mandatory-enrolment flag is no exemption: a stale session gets it too.
	stale.enrolPending = true
	for _, tc := range enrol {
		wantStepUp(t, "enrol-pending "+tc.path, stale.do(http.MethodPost, tc.path, tc.body))
	}
	if stale.mfa.setups != 0 || stale.mfa.activates != 0 {
		t.Fatalf("enrolment reached the store (setup %d, activate %d)", stale.mfa.setups, stale.mfa.activates)
	}

	allowed := map[string]*gateEnv{
		"after a password step-up": newGateEnv(false, false, true),
		"no usable password":       newGateEnv(false, false, false),
	}
	allowed["after a password step-up"].h.SetHasLocalPassword(hasPassword(true, nil))
	allowed["after a password step-up"].sess.passwordProof = true
	allowed["after a password step-up"].enrolPending = true
	allowed["no usable password"].h.SetHasLocalPassword(hasPassword(false, nil))
	for name, env := range allowed {
		for _, tc := range enrol {
			if w := env.do(http.MethodPost, tc.path, tc.body); w.Code != http.StatusOK {
				t.Fatalf("%s: %s: %d %s", name, tc.path, w.Code, w.Body.String())
			}
		}
		if env.sess.marked != 0 {
			t.Fatalf("%s: enrolling a first factor marked the session fresh", name)
		}
		// Enrolment is bound to the caller's own session, activated and never
		// "verified", and ends the other sessions' windows once.
		if !slices.Equal(env.mfa.sids, []string{"sess-1", "sess-1"}) || env.mfa.verifies != 0 {
			t.Fatalf("%s: enrolment sessions %v, verifies %d", name, env.mfa.sids, env.mfa.verifies)
		}
		if !slices.Equal(env.sess.cleared, []string{"sess-1"}) {
			t.Fatalf("%s: other sessions' step-up cleared %v", name, env.sess.cleared)
		}
	}

	// Adding TOTP next to a passkey: the code proves only the new secret, so
	// the window is not renewed. The account already had a factor, so other
	// sessions are left alone.
	second := newGateEnv(false, true, true)
	if w := second.do(http.MethodPost, enrol[1].path, enrol[1].body); w.Code != http.StatusOK || second.sess.marked != 0 || len(second.sess.cleared) != 0 {
		t.Fatalf("second factor: %d, marked %d, cleared %v", w.Code, second.sess.marked, second.sess.cleared)
	}
	// A failed activation changes nothing.
	failed := newGateEnv(false, false, true)
	failed.mfa.activateErr = user.ErrMFANotEnrolled
	if w := failed.do(http.MethodPost, enrol[1].path, enrol[1].body); w.Code != http.StatusBadRequest || len(failed.sess.cleared) != 0 {
		t.Fatalf("expired enrolment: %d %s, cleared %v", w.Code, w.Body.String(), failed.sess.cleared)
	}

	held := newGateEnv(false, true, false)
	held.enrolPending = true
	wantStepUp(t, "pending session on a passkey account", held.do(http.MethodPost, enrol[0].path, enrol[0].body))
	// Holds a factor and no usable password, outside the window: the missing
	// password exempts a FIRST factor only.
	noPassword := newGateEnv(false, true, false)
	noPassword.h.SetHasLocalPassword(hasPassword(false, nil))
	for _, tc := range enrol {
		wantStepUp(t, "factor, no password: "+tc.path, noPassword.do(http.MethodPost, tc.path, tc.body))
	}

	// Unwired or failing password lookup: never let through.
	unwired := newGateEnv(false, false, false)
	wantStepUp(t, "unwired password lookup", unwired.do(http.MethodPost, enrol[0].path, enrol[0].body))
	failing := newGateEnv(false, false, false)
	failing.h.SetHasLocalPassword(hasPassword(false, errors.New("db down")))
	if w := failing.do(http.MethodPost, enrol[0].path, enrol[0].body); w.Code != http.StatusInternalServerError {
		t.Fatalf("failing password lookup: %d %s", w.Code, w.Body.String())
	}
	if unwired.mfa.setups+failing.mfa.setups != 0 {
		t.Fatal("setup reached the store")
	}
}

// Deleting TOTP needs a fresh step-up, like deleting a passkey.
func TestDeleteTOTPNeedsAFreshStepUp(t *testing.T) {
	stale := newGateEnv(true, false, false)
	wantStepUp(t, "stale session", stale.do(http.MethodDelete, "/security/mfa/totp", ``))
	if stale.mfa.deletes != 0 {
		t.Fatal("TOTP deleted on a stale session")
	}
	fresh := newGateEnv(true, false, true)
	if w := fresh.do(http.MethodDelete, "/security/mfa/totp", ``); w.Code != http.StatusOK || fresh.mfa.deletes != 1 {
		t.Fatalf("fresh session: %d %s (deletes %d)", w.Code, w.Body.String(), fresh.mfa.deletes)
	}
}

// Deleting a TOTP that is not there is a 404 with no audit event, and only for
// a caller past the step-up gate: a stale session must not learn it.
func TestDeleteMissingTOTPIs404(t *testing.T) {
	build := func(fresh bool) (*gateEnv, chan event.Event) {
		env := newGateEnv(false, true, fresh)
		env.mfa.deleteErr = user.ErrMFAFactorNotFound
		env.h.bus = event.NewBus(nil)
		published := make(chan event.Event, 1)
		env.h.bus.Subscribe(event.MFADisabled, func(_ context.Context, ev event.Event) { published <- ev })
		return env, published
	}
	stale, _ := build(false)
	wantStepUp(t, "stale session", stale.do(http.MethodDelete, "/security/mfa/totp", ``))

	env, published := build(true)
	if w := env.do(http.MethodDelete, "/security/mfa/totp", ``); w.Code != http.StatusNotFound || bodyCode(t, w) != errcode.NumNotFound {
		t.Fatalf("missing totp: %d %s", w.Code, w.Body.String())
	}
	select {
	case <-published:
		t.Fatal("audit event for a factor that was not there")
	case <-time.After(50 * time.Millisecond):
	}

	// Any other failure is still a 500, and a real delete still publishes.
	env.mfa.deleteErr = errors.New("db down")
	if w := env.do(http.MethodDelete, "/security/mfa/totp", ``); w.Code != http.StatusInternalServerError {
		t.Fatalf("store failure: %d %s", w.Code, w.Body.String())
	}
	env.mfa.deleteErr = nil
	if w := env.do(http.MethodDelete, "/security/mfa/totp", ``); w.Code != http.StatusOK {
		t.Fatalf("real delete: %d %s", w.Code, w.Body.String())
	}
	select {
	case <-published:
	case <-time.After(2 * time.Second):
		t.Fatal("a real delete published nothing")
	}
}

// A window opened with the password closes for every gate the moment the
// account holds a factor, whichever surface or route asks.
func TestPasswordProofIsVoidOnceAFactorExists(t *testing.T) {
	for _, factor := range []struct {
		name          string
		totp, passkey bool
	}{{"totp", true, false}, {"passkey", false, true}} {
		env := newGateEnv(factor.totp, factor.passkey, true)
		env.sess.passwordProof = true
		wantStepUp(t, factor.name+": delete totp", env.do(http.MethodDelete, "/security/mfa/totp", ``))
		if env.mfa.deletes != 0 {
			t.Fatalf("%s: factor removed on a password proof", factor.name)
		}
		if factor.passkey {
			wantStepUp(t, "enrol totp", env.do(http.MethodPost, "/security/mfa/totp/setup", ``))
			wantStepUp(t, "mint codes", env.do(http.MethodPost, "/security/mfa/backup-codes", `{}`))
			wantStepUp(t, "change password", env.do(http.MethodPut, "/security/password", `{"old_password":"a","new_password":"b"}`))
		}
		if env.users.changed || env.mfa.setups != 0 || env.mfa.generated != 0 {
			t.Fatalf("%s: a write went through on a password proof", factor.name)
		}
	}
}

// Minting backup codes needs a proof made for it. An account with TOTP sends a
// code even inside the window; a passkey-only account must have proved a factor
// within the last minute, not merely within the sudo window.
func TestBackupCodesIgnoreALingeringWindow(t *testing.T) {
	const path = "/security/mfa/backup-codes"
	for _, passkey := range []bool{false, true} {
		env := newGateEnv(true, passkey, true)
		w := env.do(http.MethodPost, path, `{}`)
		if w.Code != http.StatusBadRequest || bodyCode(t, w) != errcode.NumTOTPRequired || env.mfa.generated != 0 {
			t.Fatalf("totp (passkey=%v), fresh, no code: %d %s", passkey, w.Code, w.Body.String())
		}
		if w := env.do(http.MethodPost, path, `{"totp_code":"123456"}`); w.Code != http.StatusOK || env.mfa.verifies != 1 {
			t.Fatalf("totp (passkey=%v), with a code: %d %s", passkey, w.Code, w.Body.String())
		}
	}

	env := newGateEnv(false, true, true) // the window is 5 minutes
	env.sess.age = 61 * time.Second
	wantStepUp(t, "passkey-only, proved 61s ago", env.do(http.MethodPost, path, `{}`))
	if env.mfa.generated != 0 {
		t.Fatal("codes minted on a lingering window")
	}
	env.sess.age = 30 * time.Second
	if w := env.do(http.MethodPost, path, `{}`); w.Code != http.StatusOK || env.mfa.generated != 1 {
		t.Fatalf("passkey-only, just proved: %d %s", w.Code, w.Body.String())
	}
}

// Re-verifying the TOTP the account holds is a factor proof and opens the
// window; it goes through the active-factor check, never an activation.
func TestReverifyingTOTPOpensTheWindow(t *testing.T) {
	env := newGateEnv(true, false, false)
	if w := env.do(http.MethodPost, "/security/mfa/totp/verify", `{"code":"123456"}`); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if env.sess.marked != 1 || env.mfa.verifies != 1 || env.mfa.activates != 0 || len(env.sess.cleared) != 0 {
		t.Fatalf("marked %d, verifies %d, activates %d, cleared %v", env.sess.marked, env.mfa.verifies, env.mfa.activates, env.sess.cleared)
	}
}

// Backup codes stand in for a factor: an account with none gets none, even on
// a fresh session. Accounts with a factor are covered by the tests above.
func TestBackupCodesNeedAFactor(t *testing.T) {
	for _, fresh := range []bool{false, true} {
		env := newGateEnv(false, false, fresh)
		w := env.do(http.MethodPost, "/security/mfa/backup-codes", `{}`)
		if w.Code != http.StatusForbidden || bodyCode(t, w) != errcode.NumBackupCodesNeedFactor || env.mfa.generated != 0 {
			t.Fatalf("fresh=%v: %d %s (generated %d)", fresh, w.Code, w.Body.String(), env.mfa.generated)
		}
	}
}

// The factor lookup fails closed.
func TestSecondFactorLookupFailsClosed(t *testing.T) {
	env := newGateEnv(false, true, true)
	env.h.SetHasMFA(func(context.Context, int64) (bool, error) { return false, errors.New("db down") })
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/security/mfa/backup-codes", `{}`},
		{http.MethodPost, "/security/mfa/totp/setup", ``},
		{http.MethodPut, "/security/password", `{"old_password":"Old@Password1","new_password":"New@Password1"}`},
	} {
		if w := env.do(tc.method, tc.path, tc.body); w.Code != http.StatusInternalServerError {
			t.Fatalf("%s: %d %s", tc.path, w.Code, w.Body.String())
		}
	}
	if env.mfa.generated != 0 || env.mfa.setups != 0 || env.users.changed {
		t.Fatal("a write went through on a failed factor lookup")
	}
}

// Change-password demands the second factor on a passkey-only account too;
// outside the window that is step_up_required (the SPA prompts and retries).
func TestChangePasswordPasskeyOnlyNeedsStepUp(t *testing.T) {
	body := `{"old_password":"Old@Password1","new_password":"New@Password1"}`
	env := newGateEnv(false, true, false)
	wantStepUp(t, "stale session", env.do(http.MethodPut, "/security/password", body))
	if env.users.changed {
		t.Fatal("password changed on a stale passkey-only session")
	}
	env.sess.fresh = true
	if w := env.do(http.MethodPut, "/security/password", body); w.Code != http.StatusOK || !env.users.changed {
		t.Fatalf("fresh session: %d %s", w.Code, w.Body.String())
	}
	// No factor: old password alone, as before.
	none := newGateEnv(false, false, false)
	if w := none.do(http.MethodPut, "/security/password", body); w.Code != http.StatusOK || !none.users.changed {
		t.Fatalf("no factor: %d %s", w.Code, w.Body.String())
	}
}

// A zero step-up window ("challenge every time" in the settings hint) is read
// as the default window by every self-service gate on this handler, and
// StepUpFresh, which the passkey routes use, reads it the same way.
func TestStepUpFreshZeroWindowUsesTheDefault(t *testing.T) {
	sess := &stubSessionQuerier{fresh: true}
	h := &SecurityHandler{
		namespace: "portal", sessionQuerier: sess, mfaQuerier: &countingMFAQuerier{},
		stepUpWindowFn: func() time.Duration { return 0 },
	}
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Set(authn.CtxUserID, int64(7))
	c.Set(authn.CtxSessionID, "sess-1")
	if !h.StepUpFresh(c) {
		t.Fatal("a session stamped inside the default window is not fresh")
	}
	if sess.askedFor != defaultStepUpWindow {
		t.Fatalf("zero window read as %v, want the default %v", sess.askedFor, defaultStepUpWindow)
	}
}

// Not knowing the factors must not read as "no factor", which would let a
// password proof through StepUpFresh.
func TestStepUpFreshFailsClosedOnTheFactorLookup(t *testing.T) {
	gin.SetMode(gin.TestMode)
	down := errors.New("db down")
	for name, tc := range map[string]struct {
		listErr, hasErr error
		fresh           bool
	}{"no error": {fresh: true}, "TOTP lookup": {listErr: down}, "engine lookup": {hasErr: down}} {
		env := newGateEnv(false, false, true)
		env.sess.passwordProof, env.mfa.listErr = true, tc.listErr
		env.h.SetHasMFA(func(context.Context, int64) (bool, error) { return false, tc.hasErr })
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
		c.Set(authn.CtxUserID, int64(7))
		c.Set(authn.CtxSessionID, "sess-1")
		if got := env.h.StepUpFresh(c); got != tc.fresh {
			t.Errorf("%s: fresh = %v", name, got)
		}
	}
}

// Setting a first password on an account that holds a factor needs that factor,
// proved on this session. An account with none has nothing to prove with.
func TestSetFirstPasswordNeedsTheFactor(t *testing.T) {
	const path, body = "/security/password/set", `{"new_password":"New@Password1"}`
	for _, factor := range []struct {
		name          string
		totp, passkey bool
	}{{"totp", true, false}, {"passkey", false, true}} {
		stale := newGateEnv(factor.totp, factor.passkey, false)
		stale.sess.loginProof = true
		wantStepUp(t, factor.name+", stale session", stale.do(http.MethodPost, path, body))
		password := newGateEnv(factor.totp, factor.passkey, true)
		password.sess.passwordProof = true
		wantStepUp(t, factor.name+", password proof", password.do(http.MethodPost, path, body))
		if stale.users.set || password.users.set {
			t.Fatalf("%s: password set without the factor", factor.name)
		}
		fresh := newGateEnv(factor.totp, factor.passkey, true)
		if w := fresh.do(http.MethodPost, path, body); w.Code != http.StatusOK || !fresh.users.set {
			t.Fatalf("%s, factor proved: %d %s", factor.name, w.Code, w.Body.String())
		}
	}

	none := newGateEnv(false, false, false)
	if w := none.do(http.MethodPost, path, body); w.Code != http.StatusOK || !none.users.set {
		t.Fatalf("no factor: %d %s", w.Code, w.Body.String())
	}

	failing := newGateEnv(false, false, true)
	failing.h.SetHasMFA(func(context.Context, int64) (bool, error) { return false, errors.New("db down") })
	if w := failing.do(http.MethodPost, path, body); w.Code != http.StatusInternalServerError || failing.users.set {
		t.Fatalf("failed factor lookup: %d %s", w.Code, w.Body.String())
	}
}

// The password typed at login enrols a first factor when policy demands one,
// and only then: not voluntarily, not when the policy is unknown, not late.
func TestLoginPasswordOnlyServesForcedEnrolment(t *testing.T) {
	for _, tc := range []struct {
		name     string
		required bool
		err      error
		unwired  bool
		age      time.Duration
		ok       bool
	}{
		{name: "policy requires a factor", required: true, ok: true},
		{name: "policy does not"},
		{name: "policy lookup fails", err: errors.New("db down")},
		{name: "policy lookup fails with a value", required: true, err: errors.New("db down")},
		{name: "policy lookup unwired", unwired: true},
		{name: "login too long ago", required: true, age: 6 * time.Minute},
	} {
		env := newGateEnv(false, false, false)
		env.sess.loginProof, env.sess.age = true, tc.age
		// The session flag says nothing either way; the policy decides.
		env.enrolPending = !tc.ok
		if !tc.unwired {
			env.h.SetMFARequired(func(context.Context, int64, int64) (bool, error) { return tc.required, tc.err })
		}
		for _, r := range []struct{ path, body string }{
			{"/security/mfa/totp/setup", ``}, {"/security/mfa/totp/verify", `{"code":"123456"}`},
		} {
			w := env.do(http.MethodPost, r.path, r.body)
			if !tc.ok {
				wantStepUp(t, tc.name+" "+r.path, w)
			} else if w.Code != http.StatusOK {
				t.Fatalf("%s %s: %d %s", tc.name, r.path, w.Code, w.Body.String())
			}
		}
	}
	// A second factor is never enrolled on it.
	held := newGateEnv(false, true, false)
	held.sess.loginProof = true
	held.h.SetMFARequired(func(context.Context, int64, int64) (bool, error) { return true, nil })
	wantStepUp(t, "second factor", held.do(http.MethodPost, "/security/mfa/totp/setup", ``))
}

// The code in a request body goes through the shared limiter: a wrong one
// counts, a spent one (typically by the enrolment a moment ago) does not, and a
// locked account is not even asked.
func TestBodyCodeAndTheRateLimiter(t *testing.T) {
	const path, body = "/security/mfa/backup-codes", `{"totp_code":"123456"}`
	ctx := context.Background()
	newEnv := func(verifyErr error) (*gateEnv, *miniredis.Miniredis) {
		mr := miniredis.RunT(t)
		env := newGateEnv(true, false, false)
		env.mfa.verifyErr = verifyErr
		env.h.mfaRateLimiter = authn.NewMFARateLimiter(redis.NewClient(&redis.Options{Addr: mr.Addr()}))
		return env, mr
	}

	env, mr := newEnv(fmt.Errorf("verify: %w", user.ErrMFACodeReused))
	if w := env.do(http.MethodPost, path, body); w.Code != http.StatusBadRequest || bodyCode(t, w) != errcode.NumTOTPCodeReused {
		t.Fatalf("spent code: %d %s", w.Code, w.Body.String())
	}
	if keys := mr.Keys(); len(keys) != 0 || env.mfa.generated != 0 {
		t.Fatalf("spent code: limiter keys %v, %d sets of codes", keys, env.mfa.generated)
	}

	env, _ = newEnv(errors.New("bad code"))
	tries := 0
	for ; env.h.mfaRateLimiter.Check(ctx, 7, "") == nil; tries++ {
		if tries > 100 {
			t.Fatal("wrong codes never lock the account")
		}
		if w := env.do(http.MethodPost, path, body); w.Code != http.StatusBadRequest || bodyCode(t, w) != errcode.NumInvalidCode {
			t.Fatalf("wrong code: %d %s", w.Code, w.Body.String())
		}
	}
	env.mfa.verifyErr = nil // even the right one
	w := env.do(http.MethodPost, path, body)
	if w.Code != http.StatusTooManyRequests || bodyCode(t, w) != errcode.NumTooManyAttempts || w.Header().Get("Retry-After") == "" {
		t.Fatalf("locked: %d %s", w.Code, w.Body.String())
	}
	if env.mfa.verifies != tries || env.mfa.generated != 0 {
		t.Fatalf("a locked account reached the verifier (%d of %d)", env.mfa.verifies, tries)
	}
}
