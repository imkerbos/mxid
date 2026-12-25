package app

// The factor-management gates are only as good as their wiring: which session
// namespace a freshness check reads, which lookups a route was handed. These
// tests drive the real wiring functions over the real user service, authn
// engine and session store, through HTTP.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"

	"github.com/imkerbos/mxid/internal/bootstrap"
	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/internal/domain/passkey"
	"github.com/imkerbos/mxid/internal/domain/setting"
	"github.com/imkerbos/mxid/internal/domain/user"
	"github.com/imkerbos/mxid/internal/gateway/console/settings"
	"github.com/imkerbos/mxid/internal/gateway/portal"
	"github.com/imkerbos/mxid/pkg/authz"
	"github.com/imkerbos/mxid/pkg/crypto"
	"github.com/imkerbos/mxid/pkg/ee/registry"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/event"
	"github.com/imkerbos/mxid/pkg/session"
	"github.com/imkerbos/mxid/pkg/snowflake"
)

const (
	selfUser     = int64(1)
	selfTenant   = int64(1)
	selfPassword = "Sup3rSecret!"
)

type selfEnv struct {
	t      *testing.T
	a      *bootstrap.App
	users  *user.Module
	engine *authn.Engine
	mgr    *session.Manager
	r      *gin.Engine
	gates  map[string]selfGates
	// accountErr fails the password lookup behind LocalPasswordStatus.
	accountErr error
	// mfaRequired is the mandatory-MFA policy; policyErr fails its lookup.
	mfaRequired bool
	policyErr   error
	// pwdOwedErr fails the lookup of the forced-password-change debt.
	pwdOwedErr error
	// statusErr fails the engine's lookup of the account's status.
	statusErr   error
	consoleSelf *lateGate
}

func newSelfEnv(t *testing.T) *selfEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "t.db")+"?_pragma=busy_timeout(5000)"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&user.User{}, &user.UserMFA{}, &user.MFABackupCode{}, &passkey.Passkey{}, &passkey.UserHandle{}, &user.UserPasswordHistory{}, &setting.Setting{}); err != nil {
		t.Fatal(err)
	}
	// The migration's unique key: the pending-row insert conflicts on it.
	if err := db.Exec("CREATE UNIQUE INDEX uk_user_mfa ON mxid_user_mfa (user_id, type)").Error; err != nil {
		t.Fatal(err)
	}
	// The cheapest cost: these tests check the password many times over.
	hashed, err := bcrypt.GenerateFromPassword([]byte(selfPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	hash := string(hashed)
	now := time.Now()
	if err := db.Create(&user.User{ID: selfUser, TenantID: selfTenant, Username: "alice", PasswordHash: hash, Status: 1, CreatedAt: now, UpdatedAt: now}).Error; err != nil {
		t.Fatal(err)
	}
	ids, err := snowflake.New(1)
	if err != nil {
		t.Fatal(err)
	}
	mk, err := crypto.NewMasterKey(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	rdb := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	r := gin.New()
	cfg := &bootstrap.Config{}
	cfg.Tenant.DefaultID = selfTenant
	cfg.Server.PortalURL = "https://id.example.com"
	a := &bootstrap.App{
		Config: cfg, Logger: zap.NewNop(), DB: db, Redis: rdb, Router: r,
		EventBus: event.NewBus(zap.NewNop()), IDGen: ids, MasterKey: mk,
		ConsoleGroup: r.Group("/api/v1/console"), PortalGroup: r.Group("/api/v1/portal"),
	}
	e := &selfEnv{t: t, a: a, r: r, mgr: session.NewManager(rdb, 30*time.Minute, 12*time.Hour)}
	e.users = user.Register(a)
	e.users.Service.SetTOTPReplayGuard(rdb)

	mod := authn.Register(a, e.mgr,
		authn.BuildAuthQuerierWithEmail(
			func(ctx context.Context, tid int64, name string) (*authn.UserAuth, error) {
				if e.accountErr != nil {
					return nil, e.accountErr
				}
				u, err := e.users.Repo.GetByUsername(ctx, tid, name)
				if err != nil {
					return nil, err
				}
				return &authn.UserAuth{ID: u.ID, Username: u.Username, PasswordHash: u.PasswordHash, Status: int(u.Status)}, nil
			},
			func(context.Context, int64, string) (*authn.UserAuth, error) { return nil, errors.New("unused") },
		),
		authn.BuildUserQuerier(
			func(ctx context.Context, id int64) (*authn.UserInfo, error) {
				if e.statusErr != nil {
					return nil, e.statusErr
				}
				u, err := e.users.Repo.GetByID(ctx, id)
				if err != nil {
					return nil, err
				}
				return &authn.UserInfo{ID: u.ID, Username: u.Username, Status: int(u.Status)}, nil
			},
			func(context.Context, int64, string) error { return nil },
			func(context.Context, int64, int) error { return nil },
		),
		newUserMFAVerifierAdapter(e.users))
	e.engine = mod.Engine
	mod.Handler.SetCaptchaThresholdProvider(func(context.Context, int64) int { return 100 })
	mod.Handler.SetAdminChecker(func(context.Context, int64, int64) bool { return true })
	e.mgr.SetEnrollDecider(func(ctx context.Context, _, uid int64) bool {
		has, err := e.engine.HasMFA(ctx, uid)
		return e.mfaRequired && err == nil && !has
	})
	settingSvc := setting.NewService(setting.NewRepositoryWithIDGen(db, ids), mk)
	pwdOwed := func(ctx context.Context, uid int64) (bool, error) {
		if e.pwdOwedErr != nil {
			return false, e.pwdOwedErr
		}
		return pwdChangeOwed(ctx, &e.users.Repo, settingSvc, uid, a.Logger)
	}
	e.mgr.SetPwdChangeDecider(func(ctx context.Context, _, uid int64) bool {
		owed, err := pwdOwed(ctx, uid)
		return err != nil || owed
	})
	for ns, g := range map[string]*gin.RouterGroup{session.NamespacePortal: a.PortalGroup, session.NamespaceConsole: a.ConsoleGroup} {
		g.Use(authn.AuthMiddleware(e.mgr, ns))
		g.Use(authn.PwdGateMiddleware(authn.PwdGateDeps{Namespace: ns, SessionMgr: e.mgr, MustChange: pwdOwed}))
		g.Use(authn.EnrollGateMiddleware(authn.EnrollGateDeps{Namespace: ns, SessionMgr: e.mgr, HasMFA: e.engine.HasMFA}))
		g.GET("/probe", func(c *gin.Context) { c.Status(http.StatusOK) })
	}

	sessQ := buildPortalSessionQuerier(e.mgr, a.Logger)
	gates := mountSelfSecurity(a, selfSecurityDeps{
		User: buildPortalUserQuerier(e.users, e.a.Logger), Session: sessQ, MFA: buildPortalMFAQuerier(e.users),
		Identity: buildPortalIdentityQuerier(e.users), History: nil, APITokens: nil,
		TenantID: selfTenant, Limiter: authn.NewMFARateLimiter(rdb),
		StepUpWindow: func() time.Duration { return 10 * time.Minute }, Engine: e.engine,
		MFARequired: mfaRequiredByPolicy(
			func(context.Context, int64) (setting.MFAPolicy, error) {
				p := setting.MFAPolicy{Mode: setting.MFAModeOff}
				if e.mfaRequired {
					p.Mode = setting.MFAModeAll
				}
				return p, e.policyErr
			},
			func(context.Context, int64, int64) (int, error) { return 0, nil }),
		PwdChangeOwed: pwdOwed,
	})
	e.gates = gates
	wirePasskeys(a, settingSvc, &settings.Handler{}, e.users, e.engine, sessQ.ClearStepUpOfOthers, gates)
	return e
}

func surface(ns string) (base, cookie string) {
	if ns == session.NamespaceConsole {
		return "/api/v1/console", authn.CookieConsole
	}
	return "/api/v1/portal", authn.CookiePortal
}

func (e *selfEnv) call(ns, sid, method, path, body string) *httptest.ResponseRecorder {
	base, cookie := surface(ns)
	req := httptest.NewRequest(method, base+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if sid != "" {
		req.AddCookie(&http.Cookie{Name: cookie, Value: sid})
	}
	w := httptest.NewRecorder()
	e.r.ServeHTTP(w, req)
	return w
}

func (e *selfEnv) session(ns string) string {
	e.t.Helper()
	s, err := e.mgr.Create(context.Background(), ns, selfUser, selfTenant, "ip", "ua", "local")
	if err != nil {
		e.t.Fatal(err)
	}
	return s.ID
}

// login signs in with the password over HTTP and returns the session cookie.
func (e *selfEnv) login(ns string) string {
	e.t.Helper()
	w := e.call(ns, "", http.MethodPost, "/auth/login", `{"username":"alice","password":"`+selfPassword+`"}`)
	return e.cookie(ns, w)
}

func (e *selfEnv) cookie(ns string, w *httptest.ResponseRecorder) string {
	e.t.Helper()
	_, name := surface(ns)
	for _, ck := range w.Result().Cookies() {
		if ck.Name == name && ck.Value != "" {
			return ck.Value
		}
	}
	e.t.Fatalf("no %s cookie: %d %s", name, w.Code, w.Body.String())
	return ""
}

func (e *selfEnv) addPasskey() {
	e.t.Helper()
	if err := e.a.DB.Create(&passkey.Passkey{
		ID: 900, TenantID: selfTenant, UserID: selfUser, UserHandle: []byte("h"),
		CredentialID: []byte("c"), PublicKey: []byte("k"), CreatedAt: time.Now(),
	}).Error; err != nil {
		e.t.Fatal(err)
	}
}

func answer(t *testing.T, w *httptest.ResponseRecorder) (int, map[string]any) {
	t.Helper()
	var b struct {
		Code int             `json:"code"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		t.Fatalf("%d %q: %v", w.Code, w.Body.String(), err)
	}
	data := map[string]any{}
	_ = json.Unmarshal(b.Data, &data)
	return b.Code, data
}

func want(t *testing.T, what string, w *httptest.ResponseRecorder, status, code int) {
	t.Helper()
	if got, _ := answer(t, w); w.Code != status || got != code {
		t.Fatalf("%s: %d %s, want %d / %d", what, w.Code, w.Body.String(), status, code)
	}
}

func wantStepUp(t *testing.T, what string, w *httptest.ResponseRecorder) {
	t.Helper()
	want(t, what, w, http.StatusForbidden, errcode.NumStepUpRequiredNum)
}

// enrolTOTP runs setup and verify on a session and returns the secret.
func (e *selfEnv) enrolTOTP(ns, sid string) string {
	e.t.Helper()
	w := e.call(ns, sid, http.MethodPost, "/security/mfa/totp/setup", ``)
	want(e.t, "setup", w, http.StatusOK, 0)
	_, data := answer(e.t, w)
	secret, _ := data["secret"].(string)
	want(e.t, "verify", e.call(ns, sid, http.MethodPost, "/security/mfa/totp/verify", `{"code":"`+code(e.t, secret, 0)+`"}`), http.StatusOK, 0)
	return secret
}

// code is the TOTP code `step` periods from now (+1 is still inside the skew,
// and is not the one just spent).
func code(t *testing.T, secret string, step int) string {
	t.Helper()
	c, err := totp.GenerateCode(secret, time.Now().Add(time.Duration(step)*30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Each surface's gate reads its own namespace's session: a window opened on
// one is not seen by, or lost to, the other. Covers both route families.
func TestSelfSecurityFreshnessPerSurface(t *testing.T) {
	for _, stamped := range []string{session.NamespacePortal, session.NamespaceConsole} {
		e := newSelfEnv(t)
		e.addPasskey()
		for _, ns := range []string{session.NamespacePortal, session.NamespaceConsole} {
			sid := e.session(ns)
			if ns == stamped {
				if err := e.mgr.MarkMFAVerified(context.Background(), ns, sid); err != nil {
					t.Fatal(err)
				}
			}
			del := e.call(ns, sid, http.MethodDelete, "/security/mfa/passkeys/12345", ``)
			setup := e.call(ns, sid, http.MethodPost, "/security/mfa/totp/setup", ``)
			if ns != stamped {
				wantStepUp(t, "passkey removal on "+ns, del)
				wantStepUp(t, "TOTP setup on "+ns, setup)
				continue
			}
			if del.Code != http.StatusNotFound || setup.Code != http.StatusOK {
				t.Fatalf("fresh %s refused: removal %d %s, setup %d %s", ns, del.Code, del.Body.String(), setup.Code, setup.Body.String())
			}
		}
	}
}

// A passkey-only account holds a factor on both surfaces: a password-proved
// session can neither enrol TOTP nor mint backup codes, and is not told that
// it has no factor.
func TestSelfSecurityCountsAPasskeyOnBothSurfaces(t *testing.T) {
	for _, ns := range []string{session.NamespacePortal, session.NamespaceConsole} {
		e := newSelfEnv(t)
		e.addPasskey()
		sid := e.session(ns)
		if err := e.mgr.MarkPasswordVerified(context.Background(), ns, sid); err != nil {
			t.Fatal(err)
		}
		wantStepUp(t, "TOTP setup", e.call(ns, sid, http.MethodPost, "/security/mfa/totp/setup", ``))
		wantStepUp(t, "backup codes", e.call(ns, sid, http.MethodPost, "/security/mfa/backup-codes", `{}`))
		wantStepUp(t, "second passkey", e.call(ns, sid, http.MethodPost, "/security/mfa/passkeys/register/begin", ``))
		wantStepUp(t, "passkey removal", e.call(ns, sid, http.MethodDelete, "/security/mfa/passkeys/900", ``))
	}
}

// Every enrolment route got the password lookup that reports its errors: not
// knowing whether there is a password is a refusal, not an exemption.
func TestSelfSecurityPasswordLookupFailsClosed(t *testing.T) {
	for _, ns := range []string{session.NamespacePortal, session.NamespaceConsole} {
		e := newSelfEnv(t)
		sid := e.session(ns)
		for _, path := range []string{"/security/mfa/passkeys/register/begin", "/security/mfa/totp/setup"} {
			wantStepUp(t, "stale session "+path, e.call(ns, sid, http.MethodPost, path, ``))
			e.accountErr = errors.New("db down")
			if w := e.call(ns, sid, http.MethodPost, path, ``); w.Code != http.StatusInternalServerError {
				t.Fatalf("%s %s on a failed password lookup: %d %s", ns, path, w.Code, w.Body.String())
			}
			e.accountErr = nil
		}
		// The refusals above are the gate's: with a proof the routes work.
		if err := e.mgr.MarkPasswordVerified(context.Background(), ns, sid); err != nil {
			t.Fatal(err)
		}
		want(t, "proved "+ns, e.call(ns, sid, http.MethodPost, "/security/mfa/passkeys/register/begin", ``), http.StatusOK, 0)
	}
}

// The passkey domain's hooks, as wired: a registration drops the pending TOTP
// enrolment and the backup codes older than any factor, and the routes were
// handed something that clears the other sessions.
func TestPasskeyHooksAsWired(t *testing.T) {
	ctx := context.Background()
	e := newSelfEnv(t)
	if _, _, err := e.users.Service.SetupTOTP(ctx, selfUser, "sid"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.users.Service.GenerateBackupCodes(ctx, selfUser); err != nil {
		t.Fatal(err)
	}
	if err := passkeyServiceDeps(e.a, e.users, passkey.RPSource{}).BeforeRegister(ctx, selfUser); err != nil {
		t.Fatal(err)
	}
	if rows, err := e.users.Service.ListMFA(ctx, selfUser); err != nil || len(rows) != 0 {
		t.Fatalf("pending enrolment survived: %v %v", rows, err)
	}
	if n, err := e.users.Service.CountBackupCodes(ctx, selfUser); err != nil || n != 0 {
		t.Fatalf("%d backup codes survived: %v", n, err)
	}

	sid := e.session(session.NamespacePortal)
	if err := e.mgr.MarkMFAVerified(ctx, session.NamespacePortal, sid); err != nil {
		t.Fatal(err)
	}
	d := passkeySelfDeps(e.a, session.NamespaceConsole, e.engine, buildPortalSessionQuerier(e.mgr, e.a.Logger).ClearStepUpOfOthers,
		map[string]selfGates{session.NamespaceConsole: {StepUpFresh: func(*gin.Context) bool { return true }, LoginProof: nil}})
	if d.StepUpFresh == nil || !d.StepUpFresh(nil) || d.HasMFA == nil {
		t.Fatal("a console gate is not wired")
	}
	d.ClearOtherStepUps(ctx, selfUser, "another-session")
	if s, _ := e.mgr.Get(ctx, session.NamespacePortal, sid); s.MFAVerifiedAt != nil {
		t.Fatal("the other session kept its step-up")
	}
}

// Session A proves the password while the account has no factor; the owner then
// enrols one in session B. A's window must buy it nothing: not the factor's
// removal, not a factor of its own, not backup codes.
func TestPasswordWindowDiesWithTheFirstFactor(t *testing.T) {
	const portal, console = session.NamespacePortal, session.NamespaceConsole
	stepUp := `{"password":"` + selfPassword + `"}`
	gated := func(t *testing.T, e *selfEnv, a string) {
		wantStepUp(t, "remove TOTP", e.call(portal, a, http.MethodDelete, "/security/mfa/totp", ``))
		wantStepUp(t, "remove passkey", e.call(portal, a, http.MethodDelete, "/security/mfa/passkeys/900", ``))
		wantStepUp(t, "register passkey", e.call(portal, a, http.MethodPost, "/security/mfa/passkeys/register/begin", ``))
		if w := e.call(portal, a, http.MethodPost, "/security/mfa/backup-codes", `{}`); w.Code == http.StatusOK {
			t.Fatalf("backup codes minted: %s", w.Body.String())
		}
	}

	t.Run("totp", func(t *testing.T) {
		e := newSelfEnv(t)
		a := e.session(portal)
		want(t, "step-up", e.call(portal, a, http.MethodPost, "/auth/step-up", stepUp), http.StatusOK, 0)
		b := e.login(console)
		want(t, "owner's step-up", e.call(console, b, http.MethodPost, "/auth/step-up", stepUp), http.StatusOK, 0)
		secret := e.enrolTOTP(console, b)
		gated(t, e, a)
		if s, _ := e.mgr.Get(context.Background(), portal, a); s.MFAVerifiedAt != nil {
			t.Fatal("A's stamp was not cleared")
		}
		// Not a lockout: the factor opens the window again.
		want(t, "factor step-up", e.call(portal, a, http.MethodPost, "/auth/step-up", `{"code":"`+code(t, secret, 1)+`"}`), http.StatusOK, 0)
		want(t, "remove TOTP", e.call(portal, a, http.MethodDelete, "/security/mfa/totp", ``), http.StatusOK, 0)
	})
	// The stamp still there (a clear that failed or raced): the proof kind
	// alone refuses it.
	t.Run("passkey, stamp not cleared", func(t *testing.T) {
		e := newSelfEnv(t)
		a := e.session(portal)
		want(t, "step-up", e.call(portal, a, http.MethodPost, "/auth/step-up", stepUp), http.StatusOK, 0)
		e.addPasskey()
		gated(t, e, a)
		wantStepUp(t, "enrol TOTP", e.call(portal, a, http.MethodPost, "/security/mfa/totp/setup", ``))
		w := e.call(portal, a, http.MethodPost, "/auth/step-up", stepUp)
		if w.Code == http.StatusOK {
			t.Fatal("a passkey account stepped up with its password")
		}
	})
}

// Mandatory enrolment. Right after a password login it asks for nothing more.
// A session that predates the policy and re-issues itself through SSO is
// pending too, but proved nothing: it needs the password, and /auth/step-up is
// reachable from behind the gate so it can give it.
func TestForcedEnrolmentNeedsAProvedSession(t *testing.T) {
	for _, tc := range []struct{ from, to string }{
		{session.NamespaceConsole, session.NamespacePortal},
		{session.NamespacePortal, session.NamespaceConsole},
	} {
		e := newSelfEnv(t)
		stale := e.session(tc.from)
		e.mfaRequired = true

		base, _ := surface(tc.to)
		_, fromCookie := surface(tc.from)
		req := httptest.NewRequest(http.MethodPost, base+"/auth/sso", nil)
		req.AddCookie(&http.Cookie{Name: fromCookie, Value: stale})
		w := httptest.NewRecorder()
		e.r.ServeHTTP(w, req)
		sid := e.cookie(tc.to, w)

		want(t, "gated route", e.call(tc.to, sid, http.MethodGet, "/probe", ``), http.StatusForbidden, errcode.NumMFAEnrollRequired)
		wantStepUp(t, "TOTP setup", e.call(tc.to, sid, http.MethodPost, "/security/mfa/totp/setup", ``))
		wantStepUp(t, "passkey registration", e.call(tc.to, sid, http.MethodPost, "/security/mfa/passkeys/register/begin", ``))

		_, data := answer(t, e.call(tc.to, sid, http.MethodGet, "/auth/step-up", ``))
		if data["method"] != authn.StepUpMethodPassword {
			t.Fatalf("step-up method behind the gate = %v", data)
		}
		want(t, "step-up behind the gate", e.call(tc.to, sid, http.MethodPost, "/auth/step-up", `{"password":"`+selfPassword+`"}`), http.StatusOK, 0)
		e.enrolTOTP(tc.to, sid)
		if w := e.call(tc.to, sid, http.MethodGet, "/probe", ``); w.Code != http.StatusOK {
			t.Fatalf("still gated after enrolling: %d %s", w.Code, w.Body.String())
		}
	}

	e := newSelfEnv(t)
	e.mfaRequired = true
	sid := e.login(session.NamespacePortal)
	want(t, "gated route", e.call(session.NamespacePortal, sid, http.MethodGet, "/probe", ``), http.StatusForbidden, errcode.NumMFAEnrollRequired)
	e.enrolTOTP(session.NamespacePortal, sid)
}

// A federated login is parked for a second factor when the policy applies and
// the account holds one, or when that cannot be determined.
func TestFederatedMFARequired(t *testing.T) {
	for _, tc := range []struct {
		name         string
		policy, has  bool
		err          error
		wantRequired bool
	}{
		{"policy off", false, true, nil, false},
		{"no factor", true, false, nil, false},
		{"holds a factor", true, true, nil, true},
		{"lookup fails", true, false, errors.New("db down"), true},
		{"lookup fails, policy off", false, false, errors.New("db down"), false},
	} {
		got := federatedMFARequired(
			func(context.Context, int64, int64) bool { return tc.policy },
			func(context.Context, int64) (bool, error) { return tc.has, tc.err },
		)(context.Background(), selfTenant, selfUser)
		if got != tc.wantRequired {
			t.Errorf("%s: required = %v", tc.name, got)
		}
	}
}

// mountIdentityBind mounts the external-IdP routes the way app.Run does, over
// the same freshness check it hands to them and to the enterprise features.
func (e *selfEnv) mountIdentityBind() {
	e.t.Helper()
	deps := authn.StepUpDeps{
		SessionMgr: e.mgr,
		Policy:     func(context.Context, int64) (string, time.Duration) { return "off", 10 * time.Minute },
		HasMFA:     e.engine.HasMFA,
	}
	if err := registry.RunInit(&registry.InitContext{
		App: e.a, SessionMgr: e.mgr, StepUpFresh: authn.NewStepUpChecker(deps).Fresh,
	}); err != nil {
		e.t.Fatal(err)
	}
}

// The password typed at login is worth one thing: the first factor policy
// demands. Everything else that asks for a step-up still asks, on both
// surfaces, and an explicit step-up with the password is what it always was.
func TestLoginPasswordIsNotAStepUp(t *testing.T) {
	const begin, setup = "/security/mfa/passkeys/register/begin", "/security/mfa/totp/setup"
	for _, ns := range []string{session.NamespacePortal, session.NamespaceConsole} {
		t.Run(ns, func(t *testing.T) {
			e := newSelfEnv(t)
			sid := e.login(ns)

			wantStepUp(t, "voluntary passkey", e.call(ns, sid, http.MethodPost, begin, ``))
			wantStepUp(t, "voluntary TOTP", e.call(ns, sid, http.MethodPost, setup, ``))

			e.mfaRequired, e.policyErr = true, errors.New("db down")
			wantStepUp(t, "passkey, policy unknown", e.call(ns, sid, http.MethodPost, begin, ``))
			wantStepUp(t, "TOTP, policy unknown", e.call(ns, sid, http.MethodPost, setup, ``))

			e.policyErr = nil
			want(t, "forced passkey", e.call(ns, sid, http.MethodPost, begin, ``), http.StatusOK, 0)
			want(t, "forced TOTP", e.call(ns, sid, http.MethodPost, setup, ``), http.StatusOK, 0)
			e.mfaRequired = false

			want(t, "step-up", e.call(ns, sid, http.MethodPost, "/auth/step-up", `{"password":"`+selfPassword+`"}`), http.StatusOK, 0)
			want(t, "voluntary TOTP after a step-up", e.call(ns, sid, http.MethodPost, setup, ``), http.StatusOK, 0)

			// Once a factor exists, neither password proof is worth anything.
			sid = e.login(ns)
			e.addPasskey()
			e.mfaRequired = true
			set := `{"new_password":"An0ther!Secret"}`
			wantStepUp(t, "second factor", e.call(ns, sid, http.MethodPost, setup, ``))
			wantStepUp(t, "second passkey", e.call(ns, sid, http.MethodPost, begin, ``))
			wantStepUp(t, "remove factor", e.call(ns, sid, http.MethodDelete, "/security/mfa/passkeys/900", ``))
			wantStepUp(t, "backup codes", e.call(ns, sid, http.MethodPost, "/security/mfa/backup-codes", `{}`))
			wantStepUp(t, "first password", e.call(ns, sid, http.MethodPost, "/security/password/set", set))
			if err := e.mgr.MarkMFAVerified(context.Background(), ns, sid); err != nil {
				t.Fatal(err)
			}
			// Past the gate: this account has a password, which the service refuses.
			if w := e.call(ns, sid, http.MethodPost, "/security/password/set", set); w.Code == http.StatusForbidden || w.Code == http.StatusOK {
				t.Fatalf("first password after a factor step-up: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

// Binding an external identity asks for the step-up after a password login,
// and takes the password given to one, or on a session older than the field.
func TestLoginPasswordDoesNotBindAnIdentity(t *testing.T) {
	const portal, bind = session.NamespacePortal, "/security/identities/bind/p1"
	e := newSelfEnv(t)
	e.mountIdentityBind()
	past := func(what, sid string) {
		t.Helper()
		// No binding is wired here: reaching that error is being past the gate.
		if w := e.call(portal, sid, http.MethodPost, bind, ``); w.Code != http.StatusInternalServerError {
			t.Fatalf("%s: %d %s", what, w.Code, w.Body.String())
		}
	}
	sid := e.login(portal)
	wantStepUp(t, "after a login", e.call(portal, sid, http.MethodPost, bind, ``))
	e.mfaRequired = true // the obligation widens nothing here
	wantStepUp(t, "after a login, factor owed", e.call(portal, sid, http.MethodPost, bind, ``))
	e.mfaRequired = false
	want(t, "step-up", e.call(portal, sid, http.MethodPost, "/auth/step-up", `{"password":"`+selfPassword+`"}`), http.StatusOK, 0)
	past("after a password step-up", sid)

	legacy := e.session(portal)
	key := portal + ":" + legacy
	raw, err := e.a.Redis.Get(context.Background(), key).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]any{}
	_ = json.Unmarshal(raw, &m)
	m["mfa_verified_at"] = time.Now()
	raw, _ = json.Marshal(m)
	if err := e.a.Redis.Set(context.Background(), key, raw, time.Hour).Err(); err != nil {
		t.Fatal(err)
	}
	past("legacy session", legacy)
}

func TestMFARequiredByPolicy(t *testing.T) {
	down := errors.New("db down")
	for _, tc := range []struct {
		name          string
		mode          string
		perms         int
		polErr, pErr  error
		want, wantErr bool
	}{
		{name: "off", mode: setting.MFAModeOff, perms: 1},
		{name: "unknown mode", mode: "?", perms: 1},
		{name: "all", mode: setting.MFAModeAll, want: true},
		{name: "admin", mode: setting.MFAModeAdminOnly, perms: 1, want: true},
		{name: "not an admin", mode: setting.MFAModeAdminOnly},
		{name: "policy lookup fails", mode: setting.MFAModeAll, polErr: down, wantErr: true},
		{name: "permission lookup fails", mode: setting.MFAModeAdminOnly, perms: 1, pErr: down, wantErr: true},
	} {
		got, err := mfaRequiredByPolicy(
			func(context.Context, int64) (setting.MFAPolicy, error) {
				return setting.MFAPolicy{Mode: tc.mode}, tc.polErr
			},
			func(context.Context, int64, int64) (int, error) { return tc.perms, tc.pErr },
		)(context.Background(), selfTenant, selfUser)
		if got != tc.want || (err != nil) != tc.wantErr {
			t.Errorf("%s: %v %v", tc.name, got, err)
		}
	}
}

// allPerms is a super admin's permission set.
type allPerms struct{}

func (allPerms) EffectiveBindingsForUser(context.Context, int64, int64) ([]authz.EffectiveBinding, error) {
	return []authz.EffectiveBinding{{RoleID: 1, Permissions: map[string]struct{}{"*": {}}, Source: "direct", ScopeType: authz.ScopeGlobal}}, nil
}

// mountAdminUsers mounts the admin per-user routes and both /profile surfaces
// behind the console's step-up middleware in the given MFA mode, with the
// handlers and the gates as wired. The sign-in routes stay where they were.
func (e *selfEnv) mountAdminUsers(mode string) {
	auth := e.r
	e.a.Router = gin.New()
	// Whatever is not mounted here (/auth/*, /security) the first router serves.
	e.a.Router.NoRoute(func(c *gin.Context) { c.Status(http.StatusOK); auth.ServeHTTP(c.Writer, c.Request) })
	g := e.a.Router.Group("/api/v1/console")
	g.Use(authn.AuthMiddleware(e.mgr, session.NamespaceConsole))
	g.Use(func(c *gin.Context) { c.Set(authz.CtxAuthzKey, authz.NewService(allPerms{}, nil)) })
	e.a.ConsoleGroup = g
	e.a.PortalGroup = e.a.Router.Group("/api/v1/portal", authn.AuthMiddleware(e.mgr, session.NamespacePortal))
	e.consoleSelf = new(lateGate)
	mountConsoleStepUp(e.a, authn.StepUpDeps{
		SessionMgr: e.mgr, HasMFA: e.engine.HasMFA,
		Policy: func(context.Context, int64) (string, time.Duration) { return mode, 10 * time.Minute },
	}, e.consoleSelf)
	e.users.Handler.RegisterRoutes(g)
	users := buildPortalUserQuerier(e.users, e.a.Logger)
	portalProfile := portal.NewProfileHandler(users, e.a.EventBus)
	portal.RegisterProfileRoutes(e.a.PortalGroup, portalProfile)
	mountSelfProfiles(e.a, users, portalProfile, e.gates, e.consoleSelf)
	e.r = e.a.Router
	wirePasskeys(e.a, setting.NewService(setting.NewRepositoryWithIDGen(e.a.DB, e.a.IDGen), e.a.MasterKey),
		&settings.Handler{}, e.users, e.engine, func(context.Context, int64, string) {}, e.gates)
}

const newPwdBody = `{"new_password":"An0ther!Secret","must_change":false}`

// The admin routes reach the caller's own account too. There they ask for what
// self-service asks for, whatever the MFA mode: a session holding
// user.mfa.manage is not a proof of who is using it.
func TestAdminRoutesOnSelfNeedTheSelfServiceProof(t *testing.T) {
	ctx, ns := context.Background(), session.NamespaceConsole
	const totpPath, keyPath, pwdPath = "/users/1/mfa/totp", "/users/1/passkeys/900", "/users/1/password"
	for _, mode := range []string{setting.MFAModeOff, setting.MFAModeAll} {
		t.Run(mode, func(t *testing.T) {
			e := newSelfEnv(t)
			sid := e.session(ns)
			if err := e.mgr.MarkPasswordVerified(ctx, ns, sid); err != nil {
				t.Fatal(err)
			}
			e.enrolTOTP(ns, sid)
			e.addPasskey()
			e.mountAdminUsers(mode)

			refused := func(what, sid string) {
				t.Helper()
				wantStepUp(t, what+": TOTP", e.call(ns, sid, http.MethodDelete, totpPath, ``))
				wantStepUp(t, what+": passkey", e.call(ns, sid, http.MethodDelete, keyPath, ``))
				wantStepUp(t, what+": password", e.call(ns, sid, http.MethodPut, pwdPath, newPwdBody))
			}
			bare := e.session(ns)
			refused("no proof", bare)
			if err := e.mgr.MarkPasswordVerified(ctx, ns, bare); err != nil {
				t.Fatal(err)
			}
			refused("password proof", bare)
			if mfas, err := e.users.Service.ListMFA(ctx, selfUser); err != nil || len(mfas) != 1 {
				t.Fatalf("TOTP after the refusals: %v %v", mfas, err)
			}

			if err := e.mgr.MarkMFAVerified(ctx, ns, bare); err != nil {
				t.Fatal(err)
			}
			want(t, "password", e.call(ns, bare, http.MethodPut, pwdPath, newPwdBody), http.StatusOK, 0)
			want(t, "TOTP", e.call(ns, bare, http.MethodDelete, totpPath, ``), http.StatusOK, 0)
			want(t, "passkey", e.call(ns, bare, http.MethodDelete, keyPath, ``), http.StatusOK, 0)
		})
	}
}

// With no factor there is still the password to give, and a stolen session must
// not be able to replace it without.
func TestAdminResetOfOwnPasswordWithoutAFactor(t *testing.T) {
	ns := session.NamespaceConsole
	e := newSelfEnv(t)
	e.mountAdminUsers(setting.MFAModeOff)
	sid := e.session(ns)
	wantStepUp(t, "no proof", e.call(ns, sid, http.MethodPut, "/users/1/password", newPwdBody))
	if err := e.mgr.MarkPasswordVerified(context.Background(), ns, sid); err != nil {
		t.Fatal(err)
	}
	want(t, "password proof", e.call(ns, sid, http.MethodPut, "/users/1/password", newPwdBody), http.StatusOK, 0)
}

// Someone else's account is administered as before: the permission decides, and
// the MFA mode whether the operator is challenged. The password reset is the
// exception: it is challenged in every mode.
func TestAdminRoutesOnOthersAreUnchanged(t *testing.T) {
	ctx, ns := context.Background(), session.NamespaceConsole
	const other = int64(2)
	for _, mode := range []string{setting.MFAModeOff, setting.MFAModeAll} {
		t.Run(mode, func(t *testing.T) {
			e := newSelfEnv(t)
			sid := e.session(ns)
			if err := e.mgr.MarkPasswordVerified(ctx, ns, sid); err != nil {
				t.Fatal(err)
			}
			e.enrolTOTP(ns, sid)
			now := time.Now()
			for _, row := range []any{
				&user.User{ID: other, TenantID: selfTenant, Username: "bob", Status: 1, CreatedAt: now, UpdatedAt: now},
				&user.UserMFA{ID: 50, UserID: other, Type: user.MFATypeTotp, Verified: true, CreatedAt: now, UpdatedAt: now},
				&passkey.Passkey{ID: 901, TenantID: selfTenant, UserID: other, UserHandle: []byte("h2"), CredentialID: []byte("c2"), PublicKey: []byte("k"), CreatedAt: now},
			} {
				if err := e.a.DB.Create(row).Error; err != nil {
					t.Fatal(err)
				}
			}
			e.mountAdminUsers(mode)
			calls := func() []*httptest.ResponseRecorder {
				return []*httptest.ResponseRecorder{
					e.call(ns, sid, http.MethodPut, "/users/2/password", newPwdBody),
					e.call(ns, sid, http.MethodDelete, "/users/2/mfa/totp", ``),
					e.call(ns, sid, http.MethodDelete, "/users/2/passkeys/901", ``),
				}
			}
			sid = e.session(ns)
			if mode == setting.MFAModeAll {
				for _, w := range calls() {
					wantStepUp(t, "mode all", w)
				}
			} else {
				wantStepUp(t, "password reset", e.call(ns, sid, http.MethodPut, "/users/2/password", newPwdBody))
				want(t, "TOTP, no proof", e.call(ns, sid, http.MethodDelete, "/users/2/mfa/totp", ``), http.StatusOK, 0)
				if err := e.a.DB.Create(&user.UserMFA{ID: 51, UserID: other, Type: user.MFATypeTotp, Verified: true, CreatedAt: now, UpdatedAt: now}).Error; err != nil {
					t.Fatal(err)
				}
			}
			if err := e.mgr.MarkMFAVerified(ctx, ns, sid); err != nil {
				t.Fatal(err)
			}
			for i, w := range calls() {
				if w.Code != http.StatusOK {
					t.Fatalf("call %d: %d %s", i, w.Code, w.Body.String())
				}
			}
		})
	}
}

// Backup codes go with the last factor, not with the last passkey: a user who
// still has TOTP keeps them.
func TestLastPasskeyKeepsBackupCodesWhileTOTPRemains(t *testing.T) {
	ctx, ns := context.Background(), session.NamespacePortal
	for _, withTOTP := range []bool{true, false} {
		e := newSelfEnv(t)
		sid := e.session(ns)
		if err := e.mgr.MarkPasswordVerified(ctx, ns, sid); err != nil {
			t.Fatal(err)
		}
		wantCodes := 0
		if withTOTP {
			e.enrolTOTP(ns, sid)
			wantCodes = user.BackupCodeCount
		}
		e.addPasskey()
		if _, err := e.users.Service.GenerateBackupCodes(ctx, selfUser); err != nil {
			t.Fatal(err)
		}
		if err := e.mgr.MarkMFAVerified(ctx, ns, sid); err != nil {
			t.Fatal(err)
		}
		want(t, "delete passkey", e.call(ns, sid, http.MethodDelete, "/security/mfa/passkeys/900", ``), http.StatusOK, 0)
		if n, err := e.users.Service.CountBackupCodes(ctx, selfUser); err != nil || n != wantCodes {
			t.Fatalf("TOTP %v: %d backup codes left, want %d (%v)", withTOTP, n, wantCodes, err)
		}
	}
}

// federated opens a session as a completed external sign-in leaves it.
func (e *selfEnv) federated(ns string) string {
	e.t.Helper()
	s, err := e.mgr.Create(context.Background(), ns, selfUser, selfTenant, "ip", "ua", "external:lark")
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.mgr.MarkLoginFederated(context.Background(), ns, s.ID); err != nil {
		e.t.Fatal(err)
	}
	return s.ID
}

// The account has a local password its owner may not know, and signed in
// through an external IdP. Policy demands a factor and everything else is
// closed until there is one, so that sign-in is proof enough for the first
// factor; and for nothing else, nor when nothing demands it.
func TestFederatedLoginEnrolsOnlyTheForcedFirstFactor(t *testing.T) {
	const begin, setup = "/security/mfa/passkeys/register/begin", "/security/mfa/totp/setup"
	for _, ns := range []string{session.NamespacePortal, session.NamespaceConsole} {
		t.Run(ns, func(t *testing.T) {
			e := newSelfEnv(t)
			sid := e.federated(ns)
			both := func(what string) {
				t.Helper()
				wantStepUp(t, what+": passkey", e.call(ns, sid, http.MethodPost, begin, ``))
				wantStepUp(t, what+": TOTP", e.call(ns, sid, http.MethodPost, setup, ``))
			}
			both("no obligation")
			e.mfaRequired, e.policyErr = true, errors.New("db down")
			both("policy unknown")
			e.policyErr = nil

			// A session that never carried the stamp stays where it was.
			own := sid
			sid = e.session(ns)
			both("no login proof")
			sid = own

			// Everything else that asks for a step-up still does.
			others := func(what string) {
				t.Helper()
				wantStepUp(t, what+": remove TOTP", e.call(ns, sid, http.MethodDelete, "/security/mfa/totp", ``))
				wantStepUp(t, what+": remove passkey", e.call(ns, sid, http.MethodDelete, "/security/mfa/passkeys/900", ``))
			}
			others("no factor")

			sid = e.federated(ns)
			want(t, "gated until enrolled", e.call(ns, sid, http.MethodGet, "/probe", ``), http.StatusForbidden, errcode.NumMFAEnrollRequired)
			want(t, "forced passkey", e.call(ns, sid, http.MethodPost, begin, ``), http.StatusOK, 0)
			e.enrolTOTP(ns, sid)
			if w := e.call(ns, sid, http.MethodGet, "/probe", ``); w.Code != http.StatusOK {
				t.Fatalf("still gated after enrolling: %d %s", w.Code, w.Body.String())
			}

			// With a factor held, the obligation is met and the proof is void.
			sid = e.federated(ns)
			wantStepUp(t, "second factor", e.call(ns, sid, http.MethodPost, begin, ``))
			others("factor held")

			e = newSelfEnv(t)
			e.mfaRequired = true
			e.addPasskey()
			sid = e.federated(ns)
			both("passkey held")
			others("passkey held")
			wantStepUp(t, "backup codes", e.call(ns, sid, http.MethodPost, "/security/mfa/backup-codes", `{}`))
			wantStepUp(t, "first password", e.call(ns, sid, http.MethodPost, "/security/password/set", `{"new_password":"An0ther!Secret"}`))
		})
	}
}

func TestFederatedLoginProofExpires(t *testing.T) {
	e := newSelfEnv(t)
	e.mfaRequired = true
	e.wantProofExpires(session.NamespacePortal, e.federated(session.NamespacePortal))
}

// wantProofExpires ages the session's stamp across the edge of the window.
func (e *selfEnv) wantProofExpires(ns, sid string) {
	e.t.Helper()
	t := e.t
	src, err := e.mgr.Get(context.Background(), ns, sid)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		age time.Duration
		ok  bool
	}{{9 * time.Minute, true}, {11 * time.Minute, false}} { // the window is 10
		at := time.Now().Add(-tc.age)
		src.MFAVerifiedAt = &at
		if err := e.mgr.CarryStepUp(context.Background(), ns, sid, src); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{"/security/mfa/passkeys/register/begin", "/security/mfa/totp/setup"} {
			w := e.call(ns, sid, http.MethodPost, p, ``)
			if tc.ok {
				want(t, p, w, http.StatusOK, 0)
			} else {
				wantStepUp(t, p, w)
			}
		}
	}
}

// Under the very obligation that lets it enrol a factor, a federated sign-in
// binds no further identity.
func TestFederatedLoginDoesNotBindAnotherIdentity(t *testing.T) {
	e := newSelfEnv(t)
	e.mountIdentityBind()
	sid := e.federated(session.NamespacePortal)
	e.mfaRequired = true
	wantStepUp(t, "bind", e.call(session.NamespacePortal, sid, http.MethodPost, "/security/identities/bind/p1", ``))
}

// A forced enrolment is often followed by a forced password change, with the
// code that just activated the authenticator still on the screen.
func TestSpentCodeAfterEnrolmentIsNotCalledWrong(t *testing.T) {
	ns := session.NamespacePortal
	e := newSelfEnv(t)
	e.mfaRequired = true
	sid := e.login(ns)
	secret := e.enrolTOTP(ns, sid)
	want(t, "change password with the spent code", e.call(ns, sid, http.MethodPut, "/security/password",
		`{"old_password":"`+selfPassword+`","new_password":"N3wSecret!!xx","totp_code":"`+code(t, secret, 0)+`"}`),
		http.StatusBadRequest, errcode.NumTOTPCodeReused)
}

// mountPasswordless mounts the portal's magic-link and SMS-code sign-ins and
// gives the user an address and a phone. The one-shot values come back in the
// responses (the non-release fallback), so a test signs in as a user does.
func (e *selfEnv) mountPasswordless() {
	e.t.Helper()
	if err := e.a.DB.Model(&user.User{}).Where("id = ?", selfUser).
		Updates(map[string]any{"email": "alice@example.com", "phone": "13800138000"}).Error; err != nil {
		e.t.Fatal(err)
	}
	g := e.r.Group("/api/v1/portal-public")
	users := buildPortalUserQuerier(e.users, e.a.Logger)
	mountPasswordless(g, e.engine, portal.SMSOTPHandlerOpts{
		Redis: e.a.Redis, Users: users, Logger: e.a.Logger,
		SessionMgr: e.mgr, DefaultTID: selfTenant, DevFallback: true,
	}, portal.MagicLinkHandlerOpts{
		Redis: e.a.Redis, Users: users, Logger: e.a.Logger, PortalURL: "https://id.example.com",
		SessionMgr: e.mgr, DefaultTID: selfTenant, DevFallback: true,
	})
}

func (e *selfEnv) public(method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	e.r.ServeHTTP(w, req)
	return w
}

func (e *selfEnv) magicLink() string {
	e.t.Helper()
	return e.cookie(session.NamespacePortal, e.followMagicLink())
}

// followMagicLink requests a link and returns the answer to opening it.
func (e *selfEnv) followMagicLink() *httptest.ResponseRecorder {
	e.t.Helper()
	w := e.public(http.MethodPost, "/api/v1/portal-public/auth/magic-link/send", `{"email":"alice@example.com"}`)
	want(e.t, "send link", w, http.StatusOK, 0)
	_, data := answer(e.t, w)
	link, _ := data["dev_link"].(string)
	return e.public(http.MethodGet, strings.TrimPrefix(link, "https://id.example.com"), ``)
}

func (e *selfEnv) smsCode() string {
	e.t.Helper()
	return e.cookie(session.NamespacePortal, e.submitSMSCode())
}

// submitSMSCode requests a code and returns the answer to signing in with it.
func (e *selfEnv) submitSMSCode() *httptest.ResponseRecorder {
	e.t.Helper()
	e.a.Redis.Del(context.Background(), e.a.Redis.Keys(context.Background(), "*cooldown*").Val()...)
	w := e.public(http.MethodPost, "/api/v1/portal-public/auth/sms/send", `{"phone":"13800138000"}`)
	want(e.t, "send code", w, http.StatusOK, 0)
	_, data := answer(e.t, w)
	otp, _ := data["dev_code"].(string)
	return e.public(http.MethodPost, "/api/v1/portal-public/auth/sms/login", `{"phone":"13800138000","code":"`+otp+`"}`)
}

// A magic link or an SMS code signs in someone who may not know the account's
// local password. As with an external IdP, that sign-in is proof enough for the
// first factor policy demands, and for nothing else.
func TestPasswordlessLoginEnrolsOnlyTheForcedFirstFactor(t *testing.T) {
	const ns, begin, setup = session.NamespacePortal, "/security/mfa/passkeys/register/begin", "/security/mfa/totp/setup"
	for _, m := range []struct {
		name  string
		login func(*selfEnv) string
		proof session.StepUpProof
	}{
		{"magic link", (*selfEnv).magicLink, session.StepUpProofLoginMagicLink},
		{"sms", (*selfEnv).smsCode, session.StepUpProofLoginSMS},
	} {
		fresh := func(t *testing.T) *selfEnv {
			t.Helper()
			e := newSelfEnv(t)
			e.mountIdentityBind()
			e.mountPasswordless()
			return e
		}
		neither := func(t *testing.T, e *selfEnv, sid, what string) {
			t.Helper()
			wantStepUp(t, what+": passkey", e.call(ns, sid, http.MethodPost, begin, ``))
			wantStepUp(t, what+": TOTP", e.call(ns, sid, http.MethodPost, setup, ``))
		}
		others := func(t *testing.T, e *selfEnv, sid, what string) {
			t.Helper()
			wantStepUp(t, what+": remove TOTP", e.call(ns, sid, http.MethodDelete, "/security/mfa/totp", ``))
			wantStepUp(t, what+": remove passkey", e.call(ns, sid, http.MethodDelete, "/security/mfa/passkeys/900", ``))
		}
		bind := func(t *testing.T, e *selfEnv, sid, what string) {
			t.Helper()
			wantStepUp(t, what+": bind identity", e.call(ns, sid, http.MethodPost, "/security/identities/bind/p1", ``))
		}

		t.Run(m.name+", owed", func(t *testing.T) {
			e := fresh(t)
			e.mfaRequired = true
			sid := m.login(e)
			if s, _ := e.mgr.Get(context.Background(), ns, sid); s == nil || s.StepUpProof != m.proof {
				t.Fatalf("session = %+v, want proof %q", s, m.proof)
			}
			want(t, "gated until enrolled", e.call(ns, sid, http.MethodGet, "/probe", ``), http.StatusForbidden, errcode.NumMFAEnrollRequired)
			others(t, e, sid, "no factor")
			want(t, "forced passkey", e.call(ns, sid, http.MethodPost, begin, ``), http.StatusOK, 0)
			e.enrolTOTP(ns, sid)
			if w := e.call(ns, sid, http.MethodGet, "/probe", ``); w.Code != http.StatusOK {
				t.Fatalf("still gated after enrolling: %d %s", w.Code, w.Body.String())
			}
		})
		t.Run(m.name+", not owed", func(t *testing.T) {
			e := fresh(t)
			sid := m.login(e)
			neither(t, e, sid, "no obligation")
			e.mfaRequired, e.policyErr = true, errors.New("db down")
			neither(t, e, sid, "policy unknown")
			// The enrolment gate reads the flag set at login, so this session gets
			// past it to the step-up gate, which the obligation does not open.
			e.policyErr = nil
			bind(t, e, sid, "factor owed")
		})
		t.Run(m.name+", factor held", func(t *testing.T) {
			// The factor arrives after the login, or the login would ask for it.
			e := fresh(t)
			sid := m.login(e)
			e.addPasskey()
			e.mfaRequired = true
			neither(t, e, sid, "factor held")
			others(t, e, sid, "factor held")
			bind(t, e, sid, "factor held")
			wantStepUp(t, "backup codes", e.call(ns, sid, http.MethodPost, "/security/mfa/backup-codes", `{}`))
			wantStepUp(t, "first password", e.call(ns, sid, http.MethodPost, "/security/password/set", `{"new_password":"An0ther!Secret"}`))
		})
		t.Run(m.name+", expired", func(t *testing.T) {
			e := fresh(t)
			e.mfaRequired = true
			e.wantProofExpires(ns, m.login(e))
		})
	}
}

// Not knowing whether TOTP is still there is not "no factor left": the backup
// codes survive a passkey removal whose lookup failed.
func TestLastPasskeyKeepsBackupCodesWhenTheTOTPLookupFails(t *testing.T) {
	ctx := context.Background()
	e := newSelfEnv(t)
	e.addPasskey()
	if _, err := e.users.Service.GenerateBackupCodes(ctx, selfUser); err != nil {
		t.Fatal(err)
	}
	hook := passkeyServiceDeps(e.a, e.users, passkey.RPSource{}).AfterLastRemoved
	if err := e.a.DB.Exec("ALTER TABLE mxid_user_mfa RENAME TO gone").Error; err != nil {
		t.Fatal(err)
	}
	if err := hook(ctx, selfUser); err == nil {
		t.Error("the failed lookup was not reported")
	}
	if n, err := e.users.Service.CountBackupCodes(ctx, selfUser); err != nil || n != user.BackupCodeCount {
		t.Fatalf("%d backup codes left, want all (%v)", n, err)
	}
}

// The step-up probe counts the account's real backup codes, on both surfaces.
func TestStepUpProbeReportsBackupCodesAsWired(t *testing.T) {
	e := newSelfEnv(t)
	e.addPasskey()
	probe := func(wantCodes bool) {
		t.Helper()
		for _, ns := range []string{session.NamespacePortal, session.NamespaceConsole} {
			w := e.call(ns, e.session(ns), http.MethodGet, "/auth/step-up", ``)
			want(t, "probe "+ns, w, http.StatusOK, 0)
			if _, data := answer(t, w); data["backup_codes"] != wantCodes || data["method"] != "webauthn" {
				t.Fatalf("%s: %v, want backup_codes %v", ns, data, wantCodes)
			}
		}
	}
	probe(false)
	if _, err := e.users.Service.GenerateBackupCodes(context.Background(), selfUser); err != nil {
		t.Fatal(err)
	}
	probe(true)
}

// Deleting a TOTP the account does not have, through the real store.
func TestSelfDeleteMissingTOTPIs404(t *testing.T) {
	for _, ns := range []string{session.NamespacePortal, session.NamespaceConsole} {
		e := newSelfEnv(t)
		e.addPasskey()
		sid := e.session(ns)
		wantStepUp(t, "stale "+ns, e.call(ns, sid, http.MethodDelete, "/security/mfa/totp", ``))
		if err := e.mgr.MarkMFAVerified(context.Background(), ns, sid); err != nil {
			t.Fatal(err)
		}
		want(t, "fresh "+ns, e.call(ns, sid, http.MethodDelete, "/security/mfa/totp", ``), http.StatusNotFound, errcode.NumNotFound)
	}
}
