package app

// What a sign-in proves, and what it does not, through the real wiring
// functions: see self_security_wiring_test.go for the environment.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/internal/domain/setting"
	"github.com/imkerbos/mxid/internal/domain/user"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/session"
)

const (
	pwdStepUp   = `{"password":"` + selfPassword + `"}`
	changePwd   = `{"old_password":"` + selfPassword + `","new_password":"An0ther!Secret"}`
	wrongOldPwd = `{"old_password":"bad","new_password":"An0ther!Secret"}`
)

// withTOTP enrols TOTP and leaves no session behind.
func (e *selfEnv) withTOTP() string {
	e.t.Helper()
	ctx, ns := context.Background(), session.NamespacePortal
	sid := e.session(ns)
	if err := e.mgr.MarkPasswordVerified(ctx, ns, sid); err != nil {
		e.t.Fatal(err)
	}
	secret := e.enrolTOTP(ns, sid)
	if err := e.mgr.Delete(ctx, ns, sid); err != nil {
		e.t.Fatal(err)
	}
	return secret
}

// next is a code the account has not spent: tests do not wait for the clock.
func (e *selfEnv) next(secret string) string {
	e.t.Helper()
	ctx := context.Background()
	if keys := e.a.Redis.Keys(ctx, "*totp*").Val(); len(keys) > 0 {
		e.a.Redis.Del(ctx, keys...)
	}
	return code(e.t, secret, 0)
}

func (e *selfEnv) redeem(ns, challenge, secret string) *httptest.ResponseRecorder {
	return e.call(ns, "", http.MethodPost, "/auth/mfa/verify", `{"challenge":"`+challenge+`","code":"`+e.next(secret)+`"}`)
}

func (e *selfEnv) passwordChallenge(ns string) string {
	e.t.Helper()
	w := e.call(ns, "", http.MethodPost, "/auth/login", pwdLogin)
	want(e.t, "password", w, http.StatusOK, 0)
	_, data := answer(e.t, w)
	tok, _ := data["challenge"].(string)
	if tok == "" {
		e.t.Fatalf("no challenge: %v", data)
	}
	return tok
}

const pwdLogin = `{"username":"alice","password":"` + selfPassword + `"}`

// loginTOTP signs in with the password and then a TOTP code.
func (e *selfEnv) loginTOTP(ns, secret string) string {
	e.t.Helper()
	return e.cookie(ns, e.redeem(ns, e.passwordChallenge(ns), secret))
}

// sso derives a session on the other surface from this one.
func (e *selfEnv) sso(from, to, sid string) string {
	e.t.Helper()
	base, _ := surface(to)
	_, fromCookie := surface(from)
	req := httptest.NewRequest(http.MethodPost, base+"/auth/sso", nil)
	req.AddCookie(&http.Cookie{Name: fromCookie, Value: sid})
	w := httptest.NewRecorder()
	e.r.ServeHTTP(w, req)
	return e.cookie(to, w)
}

func (e *selfEnv) proof(ns, sid string) session.StepUpProof {
	e.t.Helper()
	s, err := e.mgr.Get(context.Background(), ns, sid)
	if err != nil || s == nil {
		e.t.Fatalf("session %v, %v", s, err)
	}
	return s.StepUpProof
}

// Signing in with a password and a code does not open the step-up window: the
// first sensitive action asks, and one answer lasts for the window.
func TestMFALoginIsNotAStepUp(t *testing.T) {
	const ns = session.NamespaceConsole
	e := newContactEnv(t)
	secret := e.withTOTP()
	sid := e.loginTOTP(ns, secret)

	email := func(to string) *httptest.ResponseRecorder {
		return e.call(ns, sid, http.MethodPut, "/users/1", `{"email":"`+to+`"}`)
	}
	own := func() *httptest.ResponseRecorder {
		return e.call(ns, sid, http.MethodPut, "/users/1/password", newPwdBody)
	}
	wantStepUp(t, "own email", email("new@example.com"))
	wantStepUp(t, "own password", own())
	wantStepUp(t, "own profile", e.call(ns, sid, http.MethodPut, "/profile", `{"display_name":"A","email":"new@example.com"}`))
	wantStepUp(t, "remove TOTP", e.call(ns, sid, http.MethodDelete, "/security/mfa/totp", ``))
	if u := e.stored(); *u.Email != oldMail {
		t.Fatalf("a refusal wrote %q", *u.Email)
	}

	want(t, "step-up", e.call(ns, sid, http.MethodPost, "/auth/step-up", `{"code":"`+e.next(secret)+`"}`), http.StatusOK, 0)
	want(t, "own email after a step-up", email("new@example.com"), http.StatusOK, 0)
	want(t, "not asked again", email("newer@example.com"), http.StatusOK, 0)
	want(t, "own password within the window", own(), http.StatusOK, 0)
}

// The same through a passwordless sign-in on the portal and the console session
// derived from it.
func TestMFALoginCarriedToTheConsoleIsNotAStepUp(t *testing.T) {
	const portalNS, ns = session.NamespacePortal, session.NamespaceConsole
	e := newSelfEnv(t)
	e.mountPasswordless()
	secret := e.withTOTP()
	tok, _ := e.challengeOf(e.submitSMSCode())
	from := e.cookie(portalNS, e.redeem(portalNS, tok, secret))
	sid := e.sso(portalNS, ns, from)
	if p := e.proof(ns, sid); p != session.StepUpProofLoginFactor {
		t.Fatalf("derived session carries %q", p)
	}
	e.mountAdminUsers(setting.MFAModeOff)
	own := func(sid string) *httptest.ResponseRecorder {
		return e.call(ns, sid, http.MethodPut, "/users/1/password", newPwdBody)
	}
	wantStepUp(t, "derived session", own(sid))

	want(t, "step-up", e.call(ns, sid, http.MethodPost, "/auth/step-up", `{"code":"`+e.next(secret)+`"}`), http.StatusOK, 0)
	want(t, "after a step-up", own(sid), http.StatusOK, 0)
	want(t, "not asked again", own(sid), http.StatusOK, 0)
}

// With the mode on, the general console gate treats the login the same.
func TestMFALoginIsNotAStepUpForTheModeGate(t *testing.T) {
	const ns = session.NamespaceConsole
	e := newContactEnv(t)
	secret := e.withTOTP()
	e.mountAdminUsers(setting.MFAModeAll)
	sid := e.loginTOTP(ns, secret)
	del := func() *httptest.ResponseRecorder {
		return e.call(ns, sid, http.MethodDelete, "/users/999/mfa/totp", ``)
	}
	wantStepUp(t, "delete", del())
	want(t, "step-up", e.call(ns, sid, http.MethodPost, "/auth/step-up", `{"code":"`+e.next(secret)+`"}`), http.StatusOK, 0)
	if w := del(); w.Code == http.StatusForbidden {
		t.Fatalf("after a step-up: %d %s", w.Code, w.Body.String())
	}
}

// A forced change comes seconds after the login that spent the only code the
// user has, and everything else is closed until it is done. That sign-in, with
// the old password, is enough for it, and for no other change.
func TestForcedPasswordChangeTakesTheLogin(t *testing.T) {
	ctx := context.Background()
	const path = "/security/password"
	owe := func(e *selfEnv, owed bool) {
		e.t.Helper()
		if err := e.a.DB.Model(&user.User{}).Where("id = ?", selfUser).Update("must_change_pwd", owed).Error; err != nil {
			e.t.Fatal(err)
		}
	}
	for _, ns := range []string{session.NamespacePortal, session.NamespaceConsole} {
		// signedIn owes the change and signs in with password and TOTP.
		signedIn := func(t *testing.T) (*selfEnv, string) {
			t.Helper()
			e := newSelfEnv(t)
			secret := e.withTOTP()
			owe(e, true)
			return e, e.loginTOTP(ns, secret)
		}
		needsCode := func(t *testing.T, what string, e *selfEnv, sid string) {
			t.Helper()
			want(t, what, e.call(ns, sid, http.MethodPut, path, changePwd), http.StatusBadRequest, errcode.NumTOTPRequired)
		}
		t.Run(ns+", forced", func(t *testing.T) {
			e, sid := signedIn(t)
			want(t, "gated", e.call(ns, sid, http.MethodGet, "/probe", ``), http.StatusForbidden, errcode.NumPasswordChangeRequired)
			want(t, "wrong old password", e.call(ns, sid, http.MethodPut, path, wrongOldPwd), http.StatusBadRequest, errcode.NumInvalidInput)
			want(t, "forced change", e.call(ns, sid, http.MethodPut, path, changePwd), http.StatusOK, 0)
			if w := e.call(ns, sid, http.MethodGet, "/probe", ``); w.Code != http.StatusOK {
				t.Fatalf("still gated: %d %s", w.Code, w.Body.String())
			}
			// Settled: the same sign-in buys no second change.
			want(t, "second change", e.call(ns, sid, http.MethodPut, path,
				`{"old_password":"An0ther!Secret","new_password":"Th1rd!Secret"}`), http.StatusBadRequest, errcode.NumTOTPRequired)
		})
		t.Run(ns+", every sign-in", func(t *testing.T) {
			for what, mark := range map[string]func(*session.Manager) func(context.Context, string, string) error{
				"password": func(m *session.Manager) func(context.Context, string, string) error {
					return m.MarkLoginPasswordVerified
				},
				"federated":  func(m *session.Manager) func(context.Context, string, string) error { return m.MarkLoginFederated },
				"magic link": func(m *session.Manager) func(context.Context, string, string) error { return m.MarkLoginMagicLink },
				"sms":        func(m *session.Manager) func(context.Context, string, string) error { return m.MarkLoginSMS },
				"factor":     func(m *session.Manager) func(context.Context, string, string) error { return m.MarkLoginFactor },
			} {
				e := newSelfEnv(t)
				e.addPasskey()
				owe(e, true)
				sid := e.session(ns)
				wantStepUp(t, what+": no proof", e.call(ns, sid, http.MethodPut, path, changePwd))
				if err := mark(e.mgr)(ctx, ns, sid); err != nil {
					t.Fatal(err)
				}
				want(t, what, e.call(ns, sid, http.MethodPut, path, changePwd), http.StatusOK, 0)
			}
		})
		t.Run(ns+", voluntary", func(t *testing.T) {
			e := newSelfEnv(t)
			secret := e.withTOTP()
			sid := e.loginTOTP(ns, secret)
			needsCode(t, "after an MFA login", e, sid)
			want(t, "step-up", e.call(ns, sid, http.MethodPost, "/auth/step-up", `{"code":"`+e.next(secret)+`"}`), http.StatusOK, 0)
			want(t, "after a step-up", e.call(ns, sid, http.MethodPut, path, changePwd), http.StatusOK, 0)
		})
		t.Run(ns+", no longer owed", func(t *testing.T) {
			e, sid := signedIn(t)
			owe(e, false)
			needsCode(t, "debt settled elsewhere", e, sid)
		})
		t.Run(ns+", owed only after the sign-in", func(t *testing.T) {
			// This session is not held at the change-password screen, so nothing
			// forces it: it can answer a step-up like any other.
			e := newSelfEnv(t)
			secret := e.withTOTP()
			sid := e.loginTOTP(ns, secret)
			owe(e, true)
			needsCode(t, "not gated", e, sid)
		})
		t.Run(ns+", debt unknown", func(t *testing.T) {
			e, sid := signedIn(t)
			e.pwdOwedErr = errors.New("db down")
			needsCode(t, "failed lookup", e, sid)
		})
		t.Run(ns+", old sign-in", func(t *testing.T) {
			e, sid := signedIn(t)
			src, err := e.mgr.Get(ctx, ns, sid)
			if err != nil {
				t.Fatal(err)
			}
			at := time.Now().Add(-11 * time.Minute) // the window is 10
			src.MFAVerifiedAt = &at
			if err := e.mgr.CarryStepUp(ctx, ns, sid, src); err != nil {
				t.Fatal(err)
			}
			needsCode(t, "past the window", e, sid)
		})
	}
}

// A magic link or an SMS code signs in no account a password would not: it is
// refused before a session, or a challenge, exists.
func TestPasswordlessLoginRefusesAnInactiveAccount(t *testing.T) {
	ctx, ns := context.Background(), session.NamespacePortal
	challenges := func(e *selfEnv) []string { return e.a.Redis.Keys(ctx, "mxid:mfa:chal:*").Val() }
	// nothing: no session, no cookie, no challenge left to redeem.
	nothing := func(t *testing.T, what string, e *selfEnv, w *httptest.ResponseRecorder) {
		t.Helper()
		ss, err := e.mgr.ListByUser(ctx, ns, selfUser)
		if err != nil || len(ss) != 0 || len(w.Result().Cookies()) != 0 {
			t.Fatalf("%s: %d sessions, cookies %v, %v", what, len(ss), w.Result().Cookies(), err)
		}
		if keys := challenges(e); len(keys) != 0 {
			t.Fatalf("%s: challenges %v", what, keys)
		}
		if _, data := answer(t, w); len(data) != 0 {
			t.Fatalf("%s: answer %v", what, data)
		}
	}
	setStatus := func(t *testing.T, e *selfEnv, status int) {
		t.Helper()
		if err := e.a.DB.Model(&user.User{}).Where("id = ?", selfUser).Update("status", status).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range []struct {
		name  string
		login func(*selfEnv) *httptest.ResponseRecorder
	}{
		{"magic link", (*selfEnv).followMagicLink},
		{"sms", (*selfEnv).submitSMSCode},
	} {
		for _, st := range []struct {
			name         string
			status, code int
		}{
			{"disabled", user.StatusDisabled, errcode.NumAccountDisabled},
			{"locked", user.StatusLocked, errcode.NumAccountLocked},
		} {
			for _, factor := range []bool{false, true} {
				name := m.name + ", " + st.name + ", no factor"
				if factor {
					name = m.name + ", " + st.name + ", with a factor"
				}
				t.Run(name, func(t *testing.T) {
					e := newSelfEnv(t)
					e.mountPasswordless()
					if factor {
						e.withTOTP()
					}
					setStatus(t, e, st.status)
					w := m.login(e)
					want(t, "login", w, http.StatusForbidden, st.code)
					nothing(t, "login", e, w)
					// The password path gives the same answer.
					want(t, "password login", e.call(ns, "", http.MethodPost, "/auth/login", pwdLogin), http.StatusForbidden, st.code)

					setStatus(t, e, user.StatusActive)
					if w := m.login(e); w.Code >= http.StatusBadRequest {
						t.Fatalf("active again: %d %s", w.Code, w.Body.String())
					}
				})
			}
			// The challenge outlives the check that preceded it.
			t.Run(m.name+", "+st.name+" before the code", func(t *testing.T) {
				e := newSelfEnv(t)
				e.mountPasswordless()
				secret := e.withTOTP()
				tok, _ := e.challengeOf(m.login(e))
				if len(challenges(e)) != 1 {
					t.Fatalf("challenges %v", challenges(e))
				}
				setStatus(t, e, st.status)
				w := e.redeem(ns, tok, secret)
				want(t, "verify", w, http.StatusForbidden, st.code)
				nothing(t, "verify", e, w)
			})
		}
		t.Run(m.name+", status unknown", func(t *testing.T) {
			for _, factor := range []bool{false, true} {
				e := newSelfEnv(t)
				e.mountPasswordless()
				if factor {
					e.withTOTP()
				}
				e.statusErr = errors.New("db down")
				w := m.login(e)
				if w.Code != http.StatusInternalServerError {
					t.Fatalf("login: %d %s", w.Code, w.Body.String())
				}
				nothing(t, "login", e, w)
			}
			e := newSelfEnv(t)
			e.mountPasswordless()
			secret := e.withTOTP()
			tok, _ := e.challengeOf(m.login(e))
			e.statusErr = errors.New("db down")
			w := e.redeem(ns, tok, secret)
			if w.Code < http.StatusInternalServerError {
				t.Fatalf("verify: %d %s", w.Code, w.Body.String())
			}
			nothing(t, "verify", e, w)
		})
	}
}

// A password login parked for its second factor is checked again the same way.
func TestPasswordLoginRechecksTheAccountAtTheSecondStep(t *testing.T) {
	for _, ns := range []string{session.NamespacePortal, session.NamespaceConsole} {
		e := newSelfEnv(t)
		secret := e.withTOTP()
		tok := e.passwordChallenge(ns)
		if err := e.a.DB.Model(&user.User{}).Where("id = ?", selfUser).Update("status", user.StatusDisabled).Error; err != nil {
			t.Fatal(err)
		}
		want(t, ns, e.redeem(ns, tok, secret), http.StatusForbidden, errcode.NumAccountDisabled)
	}
}

// The old password typed to change it and the one typed at a step-up are
// guesses at the same secret, from one budget.
func TestOldPasswordGuessesShareTheStepUpBudget(t *testing.T) {
	const tries = 15 // the limiter's threshold
	for _, ns := range []string{session.NamespacePortal, session.NamespaceConsole} {
		change := func(e *selfEnv, sid, body string) *httptest.ResponseRecorder {
			return e.call(ns, sid, http.MethodPut, "/security/password", body)
		}
		stepUp := func(e *selfEnv, sid, pwd string) *httptest.ResponseRecorder {
			return e.call(ns, sid, http.MethodPost, "/auth/step-up", `{"password":"`+pwd+`"}`)
		}
		locked := func(t *testing.T, what string, w *httptest.ResponseRecorder) {
			t.Helper()
			want(t, what, w, http.StatusTooManyRequests, errcode.NumTooManyAttempts)
			if w.Header().Get("Retry-After") == "" {
				t.Fatalf("%s: no Retry-After", what)
			}
		}
		t.Run(ns+", spent at the step-up", func(t *testing.T) {
			e := newSelfEnv(t)
			sid := e.session(ns)
			for range tries {
				if w := stepUp(e, sid, "bad"); w.Code == http.StatusOK || w.Code == http.StatusTooManyRequests {
					t.Fatalf("guess: %d %s", w.Code, w.Body.String())
				}
			}
			locked(t, "right old password", change(e, sid, changePwd))
		})
		t.Run(ns+", spent at the change", func(t *testing.T) {
			e := newSelfEnv(t)
			sid := e.session(ns)
			for range tries {
				want(t, "guess", change(e, sid, wrongOldPwd), http.StatusBadRequest, errcode.NumInvalidInput)
			}
			locked(t, "right old password", change(e, sid, changePwd))
			locked(t, "right password at the step-up", stepUp(e, sid, selfPassword))
		})
		t.Run(ns+", only guesses count, a success resets", func(t *testing.T) {
			e := newSelfEnv(t)
			e.users.Service.SetPasswordPolicyProvider(func(context.Context, int64) user.PasswordPolicy { return user.PasswordPolicy{MinLength: 8} })
			sid := e.session(ns)
			for range tries + 1 {
				if w := change(e, sid, `{"old_password":"`+selfPassword+`","new_password":"x"}`); w.Code != http.StatusBadRequest {
					t.Fatalf("weak new password: %d %s", w.Code, w.Body.String())
				}
			}
			for range tries - 1 {
				change(e, sid, wrongOldPwd)
			}
			want(t, "right old password", change(e, sid, changePwd), http.StatusOK, 0)
			want(t, "one more guess", change(e, sid, wrongOldPwd), http.StatusBadRequest, errcode.NumInvalidInput)
			want(t, "still open", change(e, sid, `{"old_password":"An0ther!Secret","new_password":"Th1rd!Secret"}`), http.StatusOK, 0)
		})
	}
}

// Each surface's profile reads its own surface's session, whichever holds the
// proof, and a gate nobody assigned refuses.
func TestProfileGatePerSurface(t *testing.T) {
	const body = `{"display_name":"Alice","email":"new@example.com"}`
	for _, stamped := range []string{session.NamespacePortal, session.NamespaceConsole} {
		e := newContactEnv(t)
		for _, ns := range []string{session.NamespacePortal, session.NamespaceConsole} {
			sid := e.session(ns)
			if ns != stamped {
				wantStepUp(t, ns, e.call(ns, sid, http.MethodPut, "/profile", body))
				continue
			}
			if err := e.mgr.MarkPasswordVerified(context.Background(), ns, sid); err != nil {
				t.Fatal(err)
			}
			want(t, ns, e.call(ns, sid, http.MethodPut, "/profile", body), http.StatusOK, 0)
			want(t, "back", e.call(ns, sid, http.MethodPut, "/profile", `{"display_name":"Alice","email":"`+oldMail+`"}`), http.StatusOK, 0)
		}
	}
	g := new(lateGate)
	if g.Fresh(nil) {
		t.Fatal("an unassigned gate let a request through")
	}
	*g = func(*gin.Context) bool { return true }
	if !g.Fresh(nil) {
		t.Fatal("the assigned gate was not asked")
	}
}
