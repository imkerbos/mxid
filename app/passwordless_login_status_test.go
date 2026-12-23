package app

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/internal/domain/user"
	"github.com/imkerbos/mxid/internal/gateway/portal"
	"github.com/imkerbos/mxid/pkg/crypto"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/session"
)

const (
	localPhone      = "13800138000"
	localEmail      = "alice@example.com"
	localPassword   = "right-password"
	localBackupCode = "ABCD-EFGH"
	localPortalURL  = "http://portal.test"
)

// backupFactor adds one backup code to stubFactor.
type backupFactor struct{ stubFactor }

func (backupFactor) ConsumeBackupCode(_ context.Context, _ int64, code string) error {
	if code != localBackupCode {
		return errors.New("wrong code")
	}
	return nil
}

// localLogin serves the SMS, magic-link and password+MFA routes over the same
// real user service and engine extLogin builds.
type localLogin struct {
	*extLogin
	router *gin.Engine
}

func newLocalLogin(t *testing.T) *localLogin {
	t.Helper()
	gin.SetMode(gin.TestMode)
	x := newExtLogin(t)
	x.seedUser(t, user.StatusActive, false)
	hash, err := crypto.HashPassword(localPassword)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if err := x.db.WithContext(x.ctx).Model(&user.User{}).Where("id = ?", extUser).
		Updates(map[string]any{"phone": localPhone, "password_hash": hash}).Error; err != nil {
		t.Fatalf("seed credentials: %v", err)
	}

	engine := x.gate.engine
	repo := x.module.Repo
	engine.SetMFAVerifier(backupFactor{})
	toAuth := func(u *user.User, err error) (*authn.UserAuth, error) {
		if err != nil {
			return nil, err
		}
		return &authn.UserAuth{ID: u.ID, Username: u.Username, PasswordHash: u.PasswordHash, Status: u.Status}, nil
	}
	engine.RegisterProvider(authn.NewLocalProvider(authn.BuildAuthQuerierWithEmail(
		func(ctx context.Context, tenantID int64, name string) (*authn.UserAuth, error) {
			return toAuth(repo.GetByUsername(ctx, tenantID, name))
		},
		func(ctx context.Context, tenantID int64, email string) (*authn.UserAuth, error) {
			return toAuth(repo.GetByEmail(ctx, tenantID, email))
		},
	)))
	auth := authn.NewHandler(engine, authn.NewCaptchaService(x.rdb), extTenant, false, "", false)
	auth.SetCaptchaThresholdProvider(func(context.Context, int64) int { return 100 })

	r := gin.New()
	auth.RegisterPortalRoutes(r.Group("/portal"))
	auth.RegisterConsoleRoutes(r.Group("/console"))
	public := r.Group("/api/v1/portal-public")
	users := buildPortalUserQuerier(x.module, zap.NewNop())
	portal.RegisterSMSOTPRoutes(public, portal.NewSMSOTPHandler(portal.SMSOTPHandlerOpts{
		Redis: x.rdb, Users: users, Logger: zap.NewNop(), SessionMgr: x.sessions,
		RequireActive: engine.RequireActiveAccount, DefaultTID: extTenant, DevFallback: true,
	}))
	portal.RegisterMagicLinkRoutes(public, portal.NewMagicLinkHandler(portal.MagicLinkHandlerOpts{
		Redis: x.rdb, Users: users, Logger: zap.NewNop(), SessionMgr: x.sessions,
		RequireActive: engine.RequireActiveAccount, DefaultTID: extTenant, DevFallback: true, PortalURL: localPortalURL,
	}))
	return &localLogin{extLogin: x, router: r}
}

type apiReply struct {
	Code int            `json:"code"`
	Data map[string]any `json:"data"`
}

func (l *localLogin) post(t *testing.T, path string, body map[string]string) (*httptest.ResponseRecorder, apiReply) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	l.router.ServeHTTP(w, req)
	var reply apiReply
	if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
		t.Fatalf("decode %s: %v", w.Body.String(), err)
	}
	return w, reply
}

func (l *localLogin) get(target string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	l.router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
	return w
}

// loginPath is one way to sign in: prove obtains the last credential the path
// asks for, finish submits it.
type loginPath struct {
	name            string
	authType, stage string
	browser         bool // finish is a page navigation, not an API call
	prove           func(t *testing.T, l *localLogin) string
	finish          func(t *testing.T, l *localLogin, proof string) (*httptest.ResponseRecorder, apiReply)
}

func mfaPath(app, factor, code string) loginPath {
	return loginPath{
		name: "mfa/" + app + "/" + factor, authType: "local", stage: "mfa",
		prove: func(t *testing.T, l *localLogin) string {
			_, reply := l.post(t, "/"+app+"/auth/login", map[string]string{"username": "alice", "password": localPassword})
			challenge, _ := reply.Data["challenge"].(string)
			if challenge == "" {
				t.Fatalf("no mfa challenge: %+v", reply)
			}
			return challenge
		},
		finish: func(t *testing.T, l *localLogin, challenge string) (*httptest.ResponseRecorder, apiReply) {
			return l.post(t, "/"+app+"/auth/mfa/verify", map[string]string{"challenge": challenge, "code": code})
		},
	}
}

var loginPaths = []loginPath{
	{
		name: "sms", authType: "sms_otp", stage: "login",
		prove: func(t *testing.T, l *localLogin) string {
			_, reply := l.post(t, "/api/v1/portal-public/auth/sms/send", map[string]string{"phone": localPhone})
			code, _ := reply.Data["dev_code"].(string)
			if code == "" {
				t.Fatalf("no code: %+v", reply)
			}
			return code
		},
		finish: func(t *testing.T, l *localLogin, code string) (*httptest.ResponseRecorder, apiReply) {
			return l.post(t, "/api/v1/portal-public/auth/sms/login", map[string]string{"phone": localPhone, "code": code})
		},
	},
	{
		name: "magic link", authType: "magic_link", stage: "login", browser: true,
		prove: func(t *testing.T, l *localLogin) string {
			_, reply := l.post(t, "/api/v1/portal-public/auth/magic-link/send", map[string]string{"email": localEmail})
			link, _ := reply.Data["dev_link"].(string)
			u, err := url.Parse(link)
			if err != nil || link == "" {
				t.Fatalf("no link: %+v (%v)", reply, err)
			}
			return u.RequestURI()
		},
		finish: func(_ *testing.T, l *localLogin, target string) (*httptest.ResponseRecorder, apiReply) {
			return l.get(target), apiReply{}
		},
	},
	mfaPath("portal", "totp", extCode),
	mfaPath("portal", "backup code", localBackupCode),
	mfaPath("console", "totp", extCode),
	mfaPath("console", "backup code", localBackupCode),
}

// sessionCount counts the user's live sessions in every namespace.
func (l *localLogin) sessionCount(t *testing.T) int {
	t.Helper()
	n := 0
	for _, ns := range []string{session.NamespacePortal, session.NamespaceConsole, session.NamespaceProtocol} {
		list, err := l.sessions.ListByUser(l.ctx, ns, extUser)
		if err != nil {
			t.Fatalf("list sessions: %v", err)
		}
		n += len(list)
	}
	return n
}

// assertNoSignIn checks the reply opened nothing: no session, no cookie.
func (l *localLogin) assertNoSignIn(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if n := l.sessionCount(t); n != 0 {
		t.Errorf("sessions = %d, want none (HTTP %d, Location %q)", n, w.Code, w.Header().Get("Location"))
	}
	if c := w.Header().Values("Set-Cookie"); len(c) != 0 {
		t.Errorf("reply set %d cookies, want none", len(c))
	}
}

// The status changes after the credential was issued, which is also how an
// account that was already locked or disabled looks to finish.
func TestSignIn_AccountMustBeActive(t *testing.T) {
	want := map[string]struct{ http, code int }{
		"locked":   {http.StatusForbidden, errcode.NumAccountLocked},
		"disabled": {http.StatusForbidden, errcode.NumAccountDisabled},
		"pending":  {http.StatusUnauthorized, errcode.NumUnauthenticated},
	}
	for _, p := range loginPaths {
		for _, tc := range refusedStatuses {
			t.Run(p.name+"/"+tc.name, func(t *testing.T) {
				l := newLocalLogin(t)
				proof := p.prove(t, l)
				l.setStatus(t, tc.status)

				w, reply := p.finish(t, l, proof)
				l.assertNoSignIn(t, w)
				if p.browser {
					if loc := w.Header().Get("Location"); w.Code != http.StatusFound || loc != localPortalURL+"/login?err=magic_refused" {
						t.Errorf("HTTP %d, Location %q, want the login page and no cause", w.Code, loc)
					}
				} else if w.Code != want[tc.name].http || reply.Code != want[tc.name].code {
					t.Errorf("HTTP %d code %d, want %+v", w.Code, reply.Code, want[tc.name])
				}
				l.assertRefusalRecorded(t, p.authType, p.stage, tc.reason)

				// The credential is spent by the refusal, so it works no more
				// even once the account is active again.
				l.setStatus(t, user.StatusActive)
				w, _ = p.finish(t, l, proof)
				l.assertNoSignIn(t, w)
			})
		}
	}
}

func TestSignIn_AlreadyInactiveAccountIsRefused(t *testing.T) {
	for _, p := range loginPaths {
		if p.stage == "mfa" {
			continue // the password step refuses first
		}
		for _, tc := range refusedStatuses {
			t.Run(p.name+"/"+tc.name, func(t *testing.T) {
				l := newLocalLogin(t)
				l.setStatus(t, tc.status)
				w, _ := p.finish(t, l, p.prove(t, l))
				l.assertNoSignIn(t, w)
			})
		}
	}
}

func TestSignIn_UnreadableStatusIsRefused(t *testing.T) {
	for _, p := range loginPaths {
		t.Run(p.name, func(t *testing.T) {
			l := newLocalLogin(t)
			proof := p.prove(t, l)
			l.statusErr = errors.New("database detail")

			w, _ := p.finish(t, l, proof)
			l.assertNoSignIn(t, w)
			if strings.Contains(w.Body.String()+w.Header().Get("Location"), "database detail") {
				t.Error("the reply carries the internal error")
			}
			if p.browser {
				if loc := w.Header().Get("Location"); loc != localPortalURL+"/login?err=magic_refused" {
					t.Errorf("Location = %q", loc)
				}
			} else if w.Code != http.StatusInternalServerError {
				t.Errorf("HTTP %d, want 500", w.Code)
			}
		})
	}
}

func TestSignIn_ActiveAccountSignsIn(t *testing.T) {
	for _, p := range loginPaths {
		t.Run(p.name, func(t *testing.T) {
			l := newLocalLogin(t)
			w, _ := p.finish(t, l, p.prove(t, l))
			if l.sessionCount(t) == 0 || len(w.Header().Values("Set-Cookie")) == 0 {
				t.Fatalf("no sign-in: HTTP %d %s", w.Code, w.Body.String())
			}
			for _, r := range l.records(t) {
				if !r.Success {
					t.Errorf("an allowed sign-in recorded a refusal: %+v", r)
				}
			}
		})
	}
}

// A wrong code answers alike whatever the account's status: the status is only
// for someone who proved they hold the phone or the factor.
func TestSignIn_WrongCodeDoesNotRevealStatus(t *testing.T) {
	for _, status := range []int{user.StatusActive, user.StatusLocked, user.StatusDisabled} {
		l := newLocalLogin(t)
		loginPaths[0].prove(t, l)
		challenge := mfaPath("portal", "totp", extCode).prove(t, l)
		l.setStatus(t, status)
		if w, reply := l.post(t, "/api/v1/portal-public/auth/sms/login",
			map[string]string{"phone": localPhone, "code": "abcdef"}); w.Code != http.StatusBadRequest || reply.Code != errcode.NumInvalidInput {
			t.Errorf("sms, status %d: HTTP %d code %d", status, w.Code, reply.Code)
		}
		if w, reply := l.post(t, "/portal/auth/mfa/verify",
			map[string]string{"challenge": challenge, "code": "000000"}); w.Code != http.StatusUnauthorized || reply.Code != errcode.NumInvalidMFACode {
			t.Errorf("mfa, status %d: HTTP %d code %d", status, w.Code, reply.Code)
		}
	}
}

// Run cannot be built in a unit test, so this reads the wiring: both portal
// sign-in handlers get the engine's account check. Left out, they refuse
// everyone.
func TestPasswordlessHandlersReceiveTheAccountCheck(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "run.go", nil, 0)
	if err != nil {
		t.Fatalf("parse run.go: %v", err)
	}
	missing := map[string]bool{"SMSOTPHandlerOpts": true, "MagicLinkHandlerOpts": true}
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		typ, ok := lit.Type.(*ast.SelectorExpr)
		if !ok || !missing[typ.Sel.Name] {
			return true
		}
		for _, e := range lit.Elts {
			kv, ok := e.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			key, ok := kv.Key.(*ast.Ident)
			if !ok || key.Name != "RequireActive" {
				continue
			}
			// authnModule.Engine.RequireActiveAccount
			if fn, ok := kv.Value.(*ast.SelectorExpr); ok && fn.Sel.Name == "RequireActiveAccount" {
				if eng, ok := fn.X.(*ast.SelectorExpr); ok && eng.Sel.Name == "Engine" {
					if mod, ok := eng.X.(*ast.Ident); ok && mod.Name == "authnModule" {
						delete(missing, typ.Sel.Name)
					}
				}
			}
		}
		return true
	})
	for name := range missing {
		t.Errorf("portal.%s.RequireActive is not the engine's account check", name)
	}
}
