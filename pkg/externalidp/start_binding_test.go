package externalidp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"gorm.io/datatypes"

	"github.com/imkerbos/mxid/pkg/auditctx"
	"github.com/imkerbos/mxid/pkg/session"
	"github.com/imkerbos/mxid/pkg/tenantscope"
)

// onlyState returns the one OAuth state there is.
func onlyState(t *testing.T, rdb *redis.Client) string {
	t.Helper()
	keys, err := rdb.Keys(context.Background(), statePrefix+"*").Result()
	if err != nil || len(keys) != 1 {
		t.Fatalf("states = %v, %v; want one", keys, err)
	}
	return strings.TrimPrefix(keys[0], statePrefix)
}

// startEnv drives start and callback of one surface as a browser would: the
// routes sit where register.go mounts them and cookies live in a jar.
type startEnv struct {
	t        *testing.T
	r        *gin.Engine
	rdb      *redis.Client
	mgr      *session.Manager
	base     string // path of the surface's /auth/external group
	ns       string
	provider *stateProvider
	binds    *bindSpy
}

const startUser = int64(4242)

var startSurfaces = map[string]string{
	session.NamespacePortal:  "/api/v1/portal-public/auth/external",
	session.NamespaceConsole: "/api/v1/console-public/auth/external",
}

func newStartEnv(t *testing.T, ns string) *startEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	rdb := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	e := &startEnv{
		t: t, r: gin.New(), rdb: rdb, ns: ns, base: startSurfaces[ns],
		mgr:      session.NewManager(rdb, 30*time.Minute, 12*time.Hour),
		provider: &stateProvider{}, binds: &bindSpy{},
	}
	reg := NewRegistry()
	reg.Register("statetest", func(*ExternalIDP) (Provider, error) { return e.provider, nil })
	svc := &Service{rdb: rdb, registry: reg, repo: flowRepo{idp: &ExternalIDP{
		ID: 31, TenantID: 42, Type: "statetest", Code: "p1", Status: StatusEnabled, Config: datatypes.JSON("{}"),
	}}}
	if ns == session.NamespaceConsole {
		NewConsoleHandler(ConsoleHandlerOpts{
			Svc: svc, Resolver: &flowResolver{userID: startUser}, SessionMgr: e.mgr, TenantID: 42,
			Gate:    func(context.Context, int64, int64) error { return nil },
			BaseURL: bindingOrigin, ConsoleURL: bindingOrigin,
			CookieName: "mxid_console_sid", CookieDomain: "example.com", CookieSecure: true,
		}).RegisterRoutes(e.r.Group("/api/v1/console-public"))
		return e
	}
	h := NewPortalHandler(PortalHandlerOpts{
		Svc: svc, Resolver: &flowResolver{userID: startUser}, SessionMgr: e.mgr, TenantID: 42,
		BaseURL: bindingOrigin, PortalURL: bindingOrigin,
		CookieName: "mxid_portal_sid", CookieDomain: "example.com", CookieSecure: true,
		BindIdentity: e.binds.Bind, StepUpFresh: stepUpAlways,
	})
	signedIn := withActor(auditctx.Actor{ActorID: startUser, TenantID: 42})
	h.RegisterRoutes(e.r.Group("/api/v1/portal-public"), signedIn)
	e.r.POST("/api/v1/portal/security/identities/bind/:idpCode", signedIn, h.startBind)
	return e
}

func newJar(t *testing.T) http.CookieJar {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return jar
}

func (e *startEnv) send(jar http.CookieJar, method, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, bindingOrigin+path, nil)
	addCookies(req, jar.Cookies(req.URL))
	w := httptest.NewRecorder()
	e.r.ServeHTTP(w, req)
	jar.SetCookies(req.URL, w.Result().Cookies())
	return w
}

// start begins a login in jar and returns its state and response.
func (e *startEnv) start(jar http.CookieJar) (string, *httptest.ResponseRecorder) {
	e.t.Helper()
	w := e.send(jar, http.MethodGet, e.base+"/p1/start")
	if w.Code != http.StatusFound {
		e.t.Fatalf("start: %d %s", w.Code, w.Body.String())
	}
	return stateFromURL(e.t, w.Header().Get("Location")), w
}

func (e *startEnv) callback(jar http.CookieJar, state string) *httptest.ResponseRecorder {
	return e.send(jar, http.MethodGet, e.base+"/p1/callback?code=idp-code&state="+url.QueryEscape(state))
}

// proofs are the step-up kinds of the user's sessions on this surface.
func (e *startEnv) proofs() []session.StepUpProof {
	e.t.Helper()
	ss, err := e.mgr.ListByUser(context.Background(), e.ns, startUser)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []session.StepUpProof
	for _, s := range ss {
		if s.MFAVerifiedAt == nil {
			e.t.Fatalf("session without a stamp: %+v", s)
		}
		out = append(out, s.StepUpProof)
	}
	return out
}

func (e *startEnv) sessions() int {
	e.t.Helper()
	ss, err := e.mgr.ListByUser(context.Background(), e.ns, startUser)
	if err != nil {
		e.t.Fatal(err)
	}
	return len(ss)
}

// refused checks that jar's callback answers exactly as one for a state that
// never existed, before the code reached the IdP, and signed no one in.
func (e *startEnv) refused(what string, jar http.CookieJar, state string) {
	e.t.Helper()
	e.provider.called = false
	got, ref := e.callback(jar, state), e.callback(newJar(e.t), "no-such-state")
	if e.provider.called {
		e.t.Fatalf("%s: the code was exchanged", what)
	}
	loc := got.Header().Get("Location")
	if got.Code != http.StatusFound || !strings.Contains(loc, "reason="+authFailureSlugGeneric) ||
		got.Code != ref.Code || loc != ref.Header().Get("Location") {
		e.t.Fatalf("%s: %d %s, unknown state: %d %s", what, got.Code, loc, ref.Code, ref.Header().Get("Location"))
	}
	if e.sessions() != 0 || e.binds.calls != 0 {
		e.t.Fatalf("%s: %d sessions, %d bindings", what, e.sessions(), e.binds.calls)
	}
}

// Someone authenticates at the IdP as themselves, keeps the callback URL
// unopened and sends it to a victim. Only the browser that started the login
// can finish it, and the attempt costs that browser nothing.
func TestForwardedCallbackIsRefused(t *testing.T) {
	for ns := range startSurfaces {
		t.Run(ns, func(t *testing.T) {
			e := newStartEnv(t, ns)
			owner, victim := newJar(t), newJar(t)
			state, w := e.start(owner)

			ck := pendingCookieIn(w, startCookieName(state))
			if ck == nil || !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteLaxMode || ck.Domain != "example.com" ||
				ck.MaxAge != int(stateTTL.Seconds()) || ck.Path != e.base+"/p1/callback" || len(ck.Value) != 43 {
				t.Fatalf("cookie = %+v", ck)
			}
			entry, err := e.rdb.Get(context.Background(), statePrefix+state).Result()
			if err != nil || strings.Contains(entry, ck.Value) || !strings.Contains(entry, browserHash(ck.Value)) {
				t.Fatalf("entry %s, %v: want the hash of the secret and not the secret", entry, err)
			}
			if strings.Contains(w.Header().Get("Location"), ck.Value) {
				t.Fatal("the secret is in the URL")
			}

			e.refused("a browser that never started", victim, state)

			// Nor one in the middle of a login of its own, which it can still finish.
			own, _ := e.start(victim)
			e.refused("a browser with its own login", victim, state)
			// Its secret under the forwarded state's cookie name does not help.
			u, _ := url.Parse(bindingOrigin + e.base + "/p1/callback")
			planted := newJar(t)
			for _, c := range victim.Cookies(u) {
				planted.SetCookies(u, []*http.Cookie{{Name: startCookieName(state), Value: c.Value, Path: "/"}})
			}
			e.refused("another login's secret", planted, state)

			for i, b := range []struct {
				jar   http.CookieJar
				state string
			}{{owner, state}, {victim, own}} {
				e.provider.called = false
				w := e.callback(b.jar, b.state)
				if !e.provider.called || e.sessions() != i+1 || strings.Contains(w.Header().Get("Location"), "reason=") {
					t.Fatalf("own browser %d: exchanged=%v sessions=%d %s", i, e.provider.called, e.sessions(), w.Header().Get("Location"))
				}
				if c := pendingCookieIn(w, startCookieName(b.state)); c == nil || c.MaxAge >= 0 || c.Path != ck.Path || c.Domain != ck.Domain {
					t.Fatalf("start cookie not cleared: %+v", c)
				}
				e.provider.called = false
				if e.callback(b.jar, b.state); e.provider.called || e.sessions() != i+1 {
					t.Fatal("a finished login was replayed")
				}
			}
		})
	}
}

// An entry with no hash (a login under way across the upgrade) is finished by
// no one, nor is one whose hash is that of "no secret".
func TestStateWithoutABrowserHashIsDead(t *testing.T) {
	for ns := range startSurfaces {
		t.Run(ns, func(t *testing.T) {
			e := newStartEnv(t, ns)
			jar := newJar(t)
			state, _ := e.start(jar)
			ctx := context.Background()
			raw, err := e.rdb.Get(ctx, statePrefix+state).Bytes()
			if err != nil {
				t.Fatal(err)
			}
			entry := map[string]any{}
			if err := json.Unmarshal(raw, &entry); err != nil {
				t.Fatal(err)
			}
			store := func() {
				raw, _ = json.Marshal(entry)
				if err := e.rdb.Set(ctx, statePrefix+state, raw, time.Minute).Err(); err != nil {
					t.Fatal(err)
				}
			}
			delete(entry, "browser_hash")
			store()
			e.refused("no hash, no cookie", newJar(t), state)
			e.refused("no hash, own cookie", jar, state)
			entry["browser_hash"] = browserHash("")
			store()
			e.refused("hash of nothing, no cookie", newJar(t), state)
		})
	}
}

// Attaching an identity to a signed-in account goes through the same state and
// callback. The session check alone would not stop a callback forwarded between
// two browsers of the same account.
func TestForwardedBindCallbackIsRefused(t *testing.T) {
	e := newStartEnv(t, session.NamespacePortal)
	jar := newJar(t)
	w := e.send(jar, http.MethodPost, "/api/v1/portal/security/identities/bind/p1")
	if w.Code != http.StatusOK {
		t.Fatalf("start bind: %d %s", w.Code, w.Body.String())
	}
	state := onlyState(t, e.rdb)
	e.refused("another browser", newJar(t), state)
	if w := e.callback(jar, state); e.binds.calls != 1 || !strings.Contains(w.Header().Get("Location"), "bind=ok") {
		t.Fatalf("own browser: %d bindings, %s", e.binds.calls, w.Header().Get("Location"))
	}
}

// A sign-in that ended at the IdP is stamped as exactly that; one that cleared
// a second factor on the way (the MFA step, or proving the matched account) as
// a factor proof.
func TestFederatedSessionsRecordWhatWasProved(t *testing.T) {
	for ns := range startSurfaces {
		e := newStartEnv(t, ns)
		jar := newJar(t)
		state, _ := e.start(jar)
		e.callback(jar, state)
		if got := e.proofs(); len(got) != 1 || got[0] != session.StepUpProofLoginFederated {
			t.Errorf("%s: proofs = %q", ns, got)
		}
	}
	for _, step := range []string{"mfa", "link"} {
		for _, passkey := range []bool{false, true} {
			e := newFinishEnv(t, nil)
			if w := e.finish(step, e.park(t, step, "/apps"), passkey); w.Code != http.StatusOK {
				t.Fatalf("%s: %d %s", step, w.Code, w.Body.String())
			}
			ss, err := e.mgr.ListByUser(context.Background(), session.NamespacePortal, finishUser)
			if err != nil || len(ss) != 1 || ss[0].StepUpProof != session.StepUpProofLoginFactor {
				t.Errorf("%s, passkey %v: %+v %v", step, passkey, ss, err)
			}
		}
	}
}

// meetOnGet holds every GET of a login state until n of them have read it, so n
// callbacks of one browser are all past the read before any consumes the entry.
type meetOnGet struct{ wg sync.WaitGroup }

func (h *meetOnGet) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h *meetOnGet) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (h *meetOnGet) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		err := next(ctx, cmd)
		if cmd.Name() == "get" && strings.HasPrefix(cmd.Args()[1].(string), statePrefix) {
			h.wg.Done()
			h.wg.Wait()
		}
		return err
	}
}

// ctxRepo records the tenant scope the callback read the IdP under.
type ctxRepo struct {
	flowRepo
	reads  *atomic.Int32
	tenant *atomic.Int64
}

func (r ctxRepo) GetByID(ctx context.Context, id int64) (*ExternalIDP, error) {
	r.reads.Add(1)
	scope, _ := tenantscope.From(ctx)
	r.tenant.Store(scope.TenantID)
	return r.flowRepo.GetByID(ctx, id)
}

// The same callback fired many times at once, by the browser it belongs to,
// signs in once; and the IdP is read in the tenant the login was started in.
func TestCallbackHasOneWinnerInItsTenant(t *testing.T) {
	const n = 8
	svc, _ := stateService(t, &stateProvider{})
	var reads atomic.Int32
	var tenant atomic.Int64
	svc.repo = ctxRepo{flowRepo: svc.repo.(flowRepo), reads: &reads, tenant: &tenant}
	started, err := svc.StartLogin(context.Background(), 42, "s", "https://id.example.com/cb", "")
	if err != nil {
		t.Fatal(err)
	}
	meet := &meetOnGet{}
	meet.wg.Add(n)
	svc.rdb.AddHook(meet)

	var won atomic.Int32
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			_, _, _, _, err := svc.FinishLogin(context.Background(), started.State, "code", started.BrowserSecret)
			switch {
			case err == nil:
				won.Add(1)
			case !errors.Is(err, ErrStateMismatch):
				t.Errorf("loser: %v, want the answer of an unknown state", err)
			}
		})
	}
	wg.Wait()
	if won.Load() != 1 || reads.Load() != 1 {
		t.Fatalf("%d callbacks succeeded, %d went past the state, want 1", won.Load(), reads.Load())
	}
	if tenant.Load() != 42 {
		t.Fatalf("IdP read under tenant %d, want 42", tenant.Load())
	}
}
