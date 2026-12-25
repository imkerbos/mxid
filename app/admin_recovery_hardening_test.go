package app

// The console and account-recovery gates, through the real wiring functions:
// see self_security_wiring_test.go for the environment.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/internal/domain/setting"
	"github.com/imkerbos/mxid/internal/domain/user"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/event"
	"github.com/imkerbos/mxid/pkg/session"
)

const (
	oldMail  = "alice@example.com"
	oldPhone = "13800138000"
)

// contactPath is one way an account can reach its own email and phone.
type contactPath struct{ name, ns, path string }

var contactPaths = []contactPath{
	{"portal profile", session.NamespacePortal, "/profile"},
	{"console profile", session.NamespaceConsole, "/profile"},
	{"admin user edit", session.NamespaceConsole, "/users/1"},
}

// newContactEnv mounts all three over an account with a verified address.
func newContactEnv(t *testing.T) *selfEnv {
	t.Helper()
	e := newSelfEnv(t)
	now := time.Now()
	if err := e.a.DB.Model(&user.User{}).Where("id = ?", selfUser).Updates(map[string]any{
		"email": oldMail, "phone": oldPhone, "display_name": "Alice", "email_verified": true, "email_verified_at": now,
	}).Error; err != nil {
		t.Fatal(err)
	}
	e.mountAdminUsers(setting.MFAModeOff)
	return e
}

func (e *selfEnv) stored() *user.User {
	e.t.Helper()
	u, err := e.users.Repo.GetByID(context.Background(), selfUser)
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

// Pointing one's own email or phone somewhere else takes a fresh step-up with
// what the account can answer, on every path to it; a proof left by the login
// is not one.
func TestOwnContactChangeNeedsAStepUp(t *testing.T) {
	ctx := context.Background()
	for _, p := range contactPaths {
		for field, body := range map[string]string{
			"email": `{"display_name":"Alice","email":"new@example.com","phone":"` + oldPhone + `"}`,
			"phone": `{"display_name":"Alice","email":"` + oldMail + `","phone":"13900139000"}`,
		} {
			t.Run(p.name+", "+field, func(t *testing.T) {
				e := newContactEnv(t)
				refused := func(what, sid string) {
					t.Helper()
					wantStepUp(t, what, e.call(p.ns, sid, http.MethodPut, p.path, body))
					if u := e.stored(); *u.Email != oldMail || *u.Phone != oldPhone || !u.EmailVerified {
						t.Fatalf("%s: a refusal wrote %+v", what, u)
					}
				}
				refused("no proof", e.session(p.ns))
				for what, mark := range map[string]func(context.Context, string, string) error{
					"password login":  e.mgr.MarkLoginPasswordVerified,
					"federated login": e.mgr.MarkLoginFederated,
					"magic link":      e.mgr.MarkLoginMagicLink,
					"sms":             e.mgr.MarkLoginSMS,
					"MFA login":       e.mgr.MarkLoginFactor,
				} {
					sid := e.session(p.ns)
					if err := mark(ctx, p.ns, sid); err != nil {
						t.Fatal(err)
					}
					refused(what, sid)
				}

				sid := e.session(p.ns)
				if err := e.mgr.MarkPasswordVerified(ctx, p.ns, sid); err != nil {
					t.Fatal(err)
				}
				e.addPasskey()
				refused("password step-up with a factor held", sid)
				if err := e.a.DB.Exec("DELETE FROM mxid_user_passkey").Error; err != nil {
					t.Fatal(err)
				}
				if err := e.a.DB.Exec("ALTER TABLE mxid_user_mfa RENAME TO gone").Error; err != nil {
					t.Fatal(err)
				}
				refused("factor lookup fails", sid)
				if err := e.a.DB.Exec("ALTER TABLE gone RENAME TO mxid_user_mfa").Error; err != nil {
					t.Fatal(err)
				}

				// The trail names the field, never the value.
				seen := make(chan event.Event, 4) // handlers run in the background
				for _, typ := range []string{event.ProfileUpdated, event.UserUpdated} {
					e.a.EventBus.Subscribe(typ, func(_ context.Context, ev event.Event) { seen <- ev })
				}
				want(t, "password step-up, no factor", e.call(p.ns, sid, http.MethodPut, p.path, body), http.StatusOK, 0)
				u := e.stored()
				if field == "email" && (*u.Email != "new@example.com" || u.EmailVerified || u.EmailVerifiedAt != nil) {
					t.Fatalf("email %q verified=%v at %v", *u.Email, u.EmailVerified, u.EmailVerifiedAt)
				}
				if field == "phone" && (*u.Phone != "13900139000" || !u.EmailVerified) {
					t.Fatalf("phone %q, email verified=%v", *u.Phone, u.EmailVerified)
				}
				select {
				case ev := <-seen:
					pl, _ := ev.Payload.(map[string]any)
					if f, _ := pl["fields"].([]string); !slices.Equal(f, []string{field}) || pl["email"] != nil || pl["phone"] != nil {
						t.Fatalf("payload = %v", ev.Payload)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("the change published nothing")
				}
			})
		}
		t.Run(p.name+", factor step-up", func(t *testing.T) {
			e := newContactEnv(t)
			e.addPasskey()
			sid := e.session(p.ns)
			if err := e.mgr.MarkMFAVerified(ctx, p.ns, sid); err != nil {
				t.Fatal(err)
			}
			want(t, "change", e.call(p.ns, sid, http.MethodPut, p.path, `{"display_name":"Alice","email":"new@example.com"}`), http.StatusOK, 0)
		})
		t.Run(p.name+", nothing moved", func(t *testing.T) {
			e := newContactEnv(t)
			sid := e.session(p.ns)
			for _, body := range []string{
				`{"display_name":"Alicia"}`,
				`{"display_name":"Alicia","email":"` + oldMail + `"}`,
				`{"display_name":"Alicia","email":"` + oldMail + `","phone":"` + oldPhone + `"}`,
			} {
				want(t, body, e.call(p.ns, sid, http.MethodPut, p.path, body), http.StatusOK, 0)
			}
			if u := e.stored(); *u.DisplayName != "Alicia" || *u.Email != oldMail || *u.Phone != oldPhone || !u.EmailVerified {
				t.Fatalf("stored %+v", u)
			}
		})
	}
	// Emptying a contact is a change where the route honours it.
	for _, p := range contactPaths[:2] {
		e := newContactEnv(t)
		wantStepUp(t, p.name+" clears the phone", e.call(p.ns, e.session(p.ns), http.MethodPut, p.path, `{"display_name":"A","phone":""}`))
	}
}

// An administrator correcting someone else's address is asked for nothing new.
// The verified mark goes with the old address, whoever changes it.
func TestAdminContactEditOfOthersIsUnchanged(t *testing.T) {
	e := newContactEnv(t)
	now, mail := time.Now(), "bob@example.com"
	if err := e.a.DB.Create(&user.User{ID: 2, TenantID: selfTenant, Username: "bob", Email: &mail, EmailVerified: true, Status: 1, CreatedAt: now, UpdatedAt: now}).Error; err != nil {
		t.Fatal(err)
	}
	ns := session.NamespaceConsole
	want(t, "edit", e.call(ns, e.session(ns), http.MethodPut, "/users/2", `{"email":"bobby@example.com"}`), http.StatusOK, 0)
	if u, err := e.users.Repo.GetByID(context.Background(), 2); err != nil || *u.Email != "bobby@example.com" || u.EmailVerified {
		t.Fatalf("%+v %v", u, err)
	}
}

// The five routes gated in every mode, over the console's real self-service
// check: with the mode off, a password step-up counts only without a factor.
// Each must also be a route the console really serves, or the entry gates
// nothing.
func TestAlwaysOnConsoleRoutes(t *testing.T) {
	ctx, ns := context.Background(), session.NamespaceConsole
	served := map[[2]string]bool{}
	for _, r := range consoleProtectedRoutes {
		served[r] = true
	}
	for _, r := range [][2]string{
		{http.MethodPost, "/roles/:id/members"},
		{http.MethodDelete, "/roles/:id/members/:mid"},
		{http.MethodPut, "/roles/:id/permissions"},
		{http.MethodPut, "/settings/mfa"},
		{http.MethodPut, "/users/:id/password"},
	} {
		t.Run(r[0]+" "+r[1], func(t *testing.T) {
			if full := "/api/v1/console" + r[1]; !served[[2]string{r[0], full}] || !authn.AlwaysNeedsStepUp(r[0], full) {
				t.Fatalf("served=%v always=%v", served[[2]string{r[0], full}], authn.AlwaysNeedsStepUp(r[0], full))
			}
			e := newSelfEnv(t)
			e.mountAdminUsers(setting.MFAModeOff)
			if !strings.HasPrefix(r[1], "/users/") {
				e.a.ConsoleGroup.Handle(r[0], r[1], func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"code": 0}) })
			}
			call := func(sid string) *httptest.ResponseRecorder {
				return e.call(ns, sid, r[0], strings.NewReplacer(":id", "1", ":mid", "2").Replace(r[1]), newPwdBody)
			}
			sid := e.session(ns)
			wantStepUp(t, "no proof", call(sid))
			if err := e.mgr.MarkLoginPasswordVerified(ctx, ns, sid); err != nil {
				t.Fatal(err)
			}
			wantStepUp(t, "login proof", call(sid))
			if err := e.mgr.MarkPasswordVerified(ctx, ns, sid); err != nil {
				t.Fatal(err)
			}
			want(t, "password step-up, no factor", call(sid), http.StatusOK, 0)

			sid = e.session(ns)
			if err := e.mgr.MarkPasswordVerified(ctx, ns, sid); err != nil {
				t.Fatal(err)
			}
			e.addPasskey()
			wantStepUp(t, "password step-up, factor held", call(sid))
			if err := e.mgr.MarkMFAVerified(ctx, ns, sid); err != nil {
				t.Fatal(err)
			}
			want(t, "factor step-up", call(sid), http.StatusOK, 0)
		})
	}
}

// challengeOf reads the second-step challenge out of either login's answer,
// having checked that no session came with it.
func (e *selfEnv) challengeOf(w *httptest.ResponseRecorder) (string, []string) {
	e.t.Helper()
	if ss, err := e.mgr.ListByUser(context.Background(), session.NamespacePortal, selfUser); err != nil || len(ss) != 0 || len(w.Result().Cookies()) != 0 {
		e.t.Fatalf("%d sessions, cookies %v, %v", len(ss), w.Result().Cookies(), err)
	}
	if w.Code == http.StatusFound {
		loc, err := url.Parse(w.Header().Get("Location"))
		if err != nil || loc.Path != "/login" || loc.RawQuery != "" {
			e.t.Fatalf("redirected to %q", w.Header().Get("Location"))
		}
		q, _ := url.ParseQuery(loc.Fragment)
		return q.Get("mfa"), strings.Split(q.Get("methods"), ",")
	}
	want(e.t, "login", w, http.StatusOK, 0)
	_, data := answer(e.t, w)
	if data["mfa_required"] != true || data["session_id"] != nil {
		e.t.Fatalf("answer %v", data)
	}
	var methods []string
	list, _ := data["mfa_methods"].([]any)
	for _, m := range list {
		s, _ := m.(string)
		methods = append(methods, s)
	}
	tok, _ := data["challenge"].(string)
	return tok, methods
}

// A magic link or an SMS code is one factor. An account that holds a second is
// asked for it, by the challenge a password login gets.
func TestPasswordlessLoginAsksForTheSecondFactor(t *testing.T) {
	ctx, ns := context.Background(), session.NamespacePortal
	for _, m := range []struct {
		name, authType string
		login          func(*selfEnv) *httptest.ResponseRecorder
	}{
		{"magic link", "magic_link", (*selfEnv).followMagicLink},
		{"sms", "sms_otp", (*selfEnv).submitSMSCode},
	} {
		// withTOTP leaves an account with TOTP and no session.
		withTOTP := func(t *testing.T) (*selfEnv, string) {
			t.Helper()
			e := newSelfEnv(t)
			e.mountPasswordless()
			sid := e.session(ns)
			if err := e.mgr.MarkPasswordVerified(ctx, ns, sid); err != nil {
				t.Fatal(err)
			}
			secret := e.enrolTOTP(ns, sid)
			if err := e.mgr.Delete(ctx, ns, sid); err != nil {
				t.Fatal(err)
			}
			return e, secret
		}
		verify := func(e *selfEnv, tok, code string) *httptest.ResponseRecorder {
			return e.call(ns, "", http.MethodPost, "/auth/mfa/verify", `{"challenge":"`+tok+`","code":"`+code+`"}`)
		}
		t.Run(m.name+", TOTP", func(t *testing.T) {
			e, secret := withTOTP(t)
			tok, methods := e.challengeOf(m.login(e))
			if tok == "" || !slices.Equal(methods, []string{"totp"}) {
				t.Fatalf("challenge %q methods %v", tok, methods)
			}
			w := verify(e, tok, code(t, secret, 1))
			s, err := e.mgr.Get(ctx, ns, e.cookie(ns, w))
			if err != nil || s == nil || s.StepUpProof != session.StepUpProofLoginFactor || s.AuthType != m.authType {
				t.Fatalf("session %+v, %v", s, err)
			}
			want(t, "spent challenge", verify(e, tok, code(t, secret, 1)), http.StatusBadRequest, errcode.NumInputRejected)
		})
		t.Run(m.name+", wrong code spends the challenge", func(t *testing.T) {
			e, secret := withTOTP(t)
			tok, _ := e.challengeOf(m.login(e))
			want(t, "wrong", verify(e, tok, "000000"), http.StatusUnauthorized, errcode.NumInvalidMFACode)
			want(t, "right, too late", verify(e, tok, code(t, secret, 1)), http.StatusBadRequest, errcode.NumInputRejected)
		})
		t.Run(m.name+", passkey only", func(t *testing.T) {
			e := newSelfEnv(t)
			e.mountPasswordless()
			e.addPasskey()
			tok, methods := e.challengeOf(m.login(e))
			if !slices.Equal(methods, []string{"webauthn"}) {
				t.Fatalf("methods %v", methods)
			}
			want(t, "passkey ceremony", e.call(ns, "", http.MethodPost, "/auth/mfa/webauthn/begin", `{"challenge":"`+tok+`"}`), http.StatusOK, 0)
		})
		t.Run(m.name+", lookup error", func(t *testing.T) {
			e := newSelfEnv(t)
			e.mountPasswordless()
			if err := e.a.DB.Exec("ALTER TABLE mxid_user_mfa RENAME TO gone").Error; err != nil {
				t.Fatal(err)
			}
			w := m.login(e)
			if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "mxid_user_mfa") {
				t.Fatalf("%d %s", w.Code, w.Body.String())
			}
			if ss, err := e.mgr.ListByUser(ctx, ns, selfUser); err != nil || len(ss) != 0 || len(w.Result().Cookies()) != 0 {
				t.Fatalf("a failed lookup left %d sessions, cookies %v, %v", len(ss), w.Result().Cookies(), err)
			}
		})
	}
}
