package passkey

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/pkg/ee/registry"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/event"
	"github.com/imkerbos/mxid/pkg/externalidp"
	"github.com/imkerbos/mxid/pkg/session"
)

// These tests run the parked federated steps end to end: the real public
// external-IdP routes, the real authn engine and limiter, the real passkey
// service and a software authenticator. Only the TOTP store is a stub.

const (
	extBase  = "/auth/external"
	goodTOTP = "123456"
	// wrongTries exceeds the MFA limiter's threshold (15).
	wrongTries = 16
	fedBrowser = "the-same-browser"
)

var fedBrowserHash = func() string {
	sum := sha256.Sum256([]byte(fedBrowser))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}()

// fedTOTP is the TOTP side of the engine: users in enrolled hold one and
// answer it with goodTOTP.
type fedTOTP struct {
	enrolled map[int64]bool
	// backups are the unspent backup codes, by user.
	backups map[int64]string
}

func (s fedTOTP) HasVerifiedTOTP(_ context.Context, id int64) (bool, error) {
	return s.enrolled[id], nil
}
func (s fedTOTP) VerifyTOTP(_ context.Context, id int64, code string) error {
	if s.enrolled[id] && code == goodTOTP {
		return nil
	}
	return errors.New("bad code")
}
func (s fedTOTP) ConsumeBackupCode(_ context.Context, id int64, code string) error {
	if s.backups[id] == "" || s.backups[id] != code {
		return errors.New("no such code")
	}
	delete(s.backups, id)
	return nil
}

type fedEnv struct {
	*fixture
	totp  fedTOTP
	eng   *authn.Engine
	ext   *externalidp.Service
	mgr   *session.Manager
	r     *gin.Engine
	binds []*registry.BindIdentityInput
}

// newFedEnv wires the public external-IdP routes to the engine the way app
// does. withPasskeys=false leaves the capability nil.
func newFedEnv(t *testing.T, withPasskeys bool) *fedEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	env := &fedEnv{fixture: newFixture(t), totp: fedTOTP{enrolled: map[int64]bool{}, backups: map[int64]string{}}}
	env.mgr = session.NewManager(env.rdb, 30*time.Minute, 12*time.Hour)
	bus := event.NewBus(nil)
	// The engine reads the account's status before it completes a login.
	users := authn.BuildUserQuerier(
		func(_ context.Context, id int64) (*authn.UserInfo, error) {
			return &authn.UserInfo{ID: id, Status: 1}, nil
		},
		func(context.Context, int64, string) error { return nil },
		func(context.Context, int64, int) error { return nil },
	)
	env.eng = authn.NewEngine(env.mgr, bus, nil, nil, users, env.rdb)
	env.eng.SetMFAVerifier(env.totp)
	env.eng.SetPasskeyVerifier(env.svc.AuthnVerifier())
	env.ext = externalidp.NewService(nil, nil, env.rdb, externalidp.NewRegistry(), bus, nil)

	opts := externalidp.PortalHandlerOpts{
		Svc: env.ext, SessionMgr: env.mgr, TenantID: testTenant, PortalURL: testPortalURL,
		VerifyStepUpTOTP: env.eng.VerifyStepUp,
		BindIdentity: func(_ context.Context, in *registry.BindIdentityInput) error {
			env.binds = append(env.binds, in)
			return nil
		},
	}
	if withPasskeys {
		opts.FederatedPasskey = &registry.FederatedPasskey{
			MFAMethods:  env.eng.FederatedMFAMethods,
			LinkOffered: env.eng.FederatedLinkPasskeyOffered,
			Begin:       env.eng.BeginPasskeyFederated,
			Finish:      env.eng.VerifyPasskeyFederated,
		}
	}
	env.r = gin.New()
	// Every request comes from the browser that started the parked login; the
	// binding itself is tested in pkg/externalidp.
	env.r.Use(func(c *gin.Context) {
		c.Request.AddCookie(&http.Cookie{Name: "mxid_ext_link", Value: fedBrowser})
		c.Request.AddCookie(&http.Cookie{Name: "mxid_ext_mfa", Value: fedBrowser})
	})
	externalidp.NewPortalHandler(opts).RegisterRoutes(env.r.Group(""), nil)
	return env
}

func (e *fedEnv) parkMFA(user int64) string {
	e.t.Helper()
	tok, err := e.ext.StorePendingMFA(e.ctx, externalidp.PendingMFA{
		UserID: user, TenantID: testTenant, Provider: "test", Username: "u", FinalURL: "/apps",
		BrowserHash: fedBrowserHash,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

func (e *fedEnv) parkLink(candidate int64) string {
	e.t.Helper()
	tok, err := e.ext.StorePendingLink(e.ctx, externalidp.PendingLink{
		CandidateUserID: candidate, TenantID: testTenant, ProviderType: "test", ProviderID: "p1",
		ExternalID: "ext-1", Username: "someone", Email: "someone@example.com", FinalURL: "/apps",
		BrowserHash: fedBrowserHash,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

func (e *fedEnv) alive(step, tok string) bool {
	var err error
	if step == "link" {
		_, err = e.ext.PeekPendingLink(e.ctx, tok)
	} else {
		_, err = e.ext.PeekPendingMFA(e.ctx, tok)
	}
	return err == nil
}

type beginBody struct {
	Ceremony string          `json:"ceremony"`
	Options  json.RawMessage `json:"options"`
}

// begin starts a passkey answer to a parked step ("mfa" or "link").
func (e *fedEnv) begin(step, tok string) beginBody {
	e.t.Helper()
	w := do(e.r, http.MethodPost, extBase+"/"+step+"/webauthn/begin", map[string]string{"token": tok})
	if w.Code != http.StatusOK {
		e.t.Fatalf("%s begin: %d %s", step, w.Code, w.Body.String())
	}
	var b beginBody
	if err := json.Unmarshal(decode(e.t, w).Data, &b); err != nil {
		e.t.Fatal(err)
	}
	return b
}

func (e *fedEnv) finish(step, tok, ceremony string, cred []byte) *httptest.ResponseRecorder {
	return do(e.r, http.MethodPost, extBase+"/"+step+"/webauthn/finish",
		map[string]any{"token": tok, "ceremony": ceremony, "credential": json.RawMessage(cred)})
}

func (e *fedEnv) code(step, tok, code string) *httptest.ResponseRecorder {
	return do(e.r, http.MethodPost, extBase+"/"+step+"/verify", map[string]string{"token": tok, "code": code})
}

func (e *fedEnv) sessions(user int64) []*session.Session {
	e.t.Helper()
	ss, err := e.mgr.ListByUser(e.ctx, nsPortal, user)
	if err != nil {
		e.t.Fatal(err)
	}
	return ss
}

func (e *fedEnv) methods(tok string) []string {
	e.t.Helper()
	w := do(e.r, http.MethodGet, extBase+"/mfa/options?token="+tok, nil)
	if w.Code != http.StatusOK {
		e.t.Fatalf("options: %d %s", w.Code, w.Body.String())
	}
	var b struct {
		Methods []string `json:"mfa_methods"`
	}
	if err := json.Unmarshal(decode(e.t, w).Data, &b); err != nil {
		e.t.Fatal(err)
	}
	return b.Methods
}

func wantRefusal(t *testing.T, what string, w *httptest.ResponseRecorder, status, code int) {
	t.Helper()
	if w.Code != status || decode(t, w).Code != code {
		t.Fatalf("%s: %d %s, want %d / %d", what, w.Code, w.Body.String(), status, code)
	}
	for _, ck := range w.Result().Cookies() {
		if ck.Value != "" {
			t.Fatalf("%s: refusal set cookie %q", what, ck.Name)
		}
	}
}

// A passkey-only user completes a parked federated login; begin leaves the
// parked token in place and only the successful finish spends it.
func TestFederatedMFAPasskeyOnlyCompletes(t *testing.T) {
	env := newFedEnv(t, true)
	a, _ := env.register(userA, bindA)
	a.count = 1
	tok := env.parkMFA(userA)

	if got := env.methods(tok); !reflect.DeepEqual(got, []string{"webauthn"}) {
		t.Fatalf("mfa_methods = %v", got)
	}
	b := env.begin("mfa", tok)
	if !env.alive("mfa", tok) {
		t.Fatal("begin consumed the parked token")
	}
	w := env.finish("mfa", tok, b.Ceremony, a.get(b.Options))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"redirect"`) {
		t.Fatalf("finish: %d %s", w.Code, w.Body.String())
	}
	ss := env.sessions(userA)
	if len(ss) != 1 || ss[0].StepUpProof != session.StepUpProofLoginFactor || ss[0].StepUpFresh(time.Now(), time.Minute, true) {
		t.Fatalf("sessions = %+v, want one with a login proof and no step-up window, like after TOTP", ss)
	}
	if len(w.Result().Cookies()) == 0 {
		t.Fatal("no session cookie")
	}
	if env.alive("mfa", tok) {
		t.Fatal("parked token survived a successful finish")
	}
	wantRefusal(t, "begin on a spent token",
		do(env.r, http.MethodPost, extBase+"/mfa/webauthn/begin", map[string]string{"token": tok}),
		http.StatusBadRequest, errcode.NumInputRejected)
}

// A leftover backup code on an account without a factor completes neither
// parked step and stays unspent; with a factor it does what it is for.
func TestFederatedBackupCodeNeedsAFactor(t *testing.T) {
	const backup = "ABCD-EFGH"
	for _, step := range []string{"mfa", "link"} {
		env := newFedEnv(t, true)
		env.totp.backups[userA] = backup
		park := env.parkMFA
		if step == "link" {
			park = env.parkLink
		}
		wrong := env.code(step, park(userA), "ZZZZ-ZZZZ")
		wantRefusal(t, step+" without a factor", env.code(step, park(userA), backup), wrong.Code, decode(t, wrong).Code)
		if env.totp.backups[userA] == "" || len(env.binds) != 0 || len(env.sessions(userA)) != 0 {
			t.Fatalf("%s: code spent, identity bound or session minted on a refusal", step)
		}
		env.totp.enrolled[userA] = true
		if w := env.code(step, park(userA), backup); w.Code != http.StatusOK || env.totp.backups[userA] != "" {
			t.Fatalf("%s with a factor: %d %s", step, w.Code, w.Body.String())
		}
	}
}

// What the step can be answered with follows the account and the surface, as
// at local login; an unknown token learns nothing.
func TestFederatedMFAOptions(t *testing.T) {
	env := newFedEnv(t, true)
	env.register(userA, bindA)
	env.totp.enrolled[userA] = true
	env.totp.enrolled[userB] = true
	if got := env.methods(env.parkMFA(userA)); !reflect.DeepEqual(got, []string{"totp", "webauthn"}) {
		t.Fatalf("both factors: %v", got)
	}
	if got := env.methods(env.parkMFA(userB)); !reflect.DeepEqual(got, []string{"totp"}) {
		t.Fatalf("totp only: %v", got)
	}
	wantRefusal(t, "unknown token", do(env.r, http.MethodGet, extBase+"/mfa/options?token=nope", nil),
		http.StatusBadRequest, errcode.NumInputRejected)

	// No relying party: not offered, and begin says why.
	env.urls.portal.Store("")
	env.totp.enrolled[userA] = false
	tok := env.parkMFA(userA)
	if got := env.methods(tok); len(got) != 0 {
		t.Fatalf("no relying party: %v", got)
	}
	wantRefusal(t, "begin without a relying party",
		do(env.r, http.MethodPost, extBase+"/mfa/webauthn/begin", map[string]string{"token": tok}),
		http.StatusForbidden, errcode.NumPasskeyUnavailable)
}

// A refused assertion is a wrong TOTP code: same answer, and the parked token
// stays for a retry inside its TTL (this differs from the local login, whose
// challenge is spent by a failure).
func TestFederatedMFAFailedFinishIsAWrongCode(t *testing.T) {
	env := newFedEnv(t, true)
	env.totp.enrolled[userA] = true
	a, _ := env.register(userA, bindA)
	tok := env.parkMFA(userA)

	wrongCode := env.code("mfa", tok, "000000")
	wantRefusal(t, "wrong TOTP", wrongCode, http.StatusBadRequest, errcode.NumInvalidMFACode)

	b := env.begin("mfa", tok)
	a.origin = testOtherOrigin
	refused := env.finish("mfa", tok, b.Ceremony, a.get(b.Options))
	wantRefusal(t, "refused passkey", refused, wrongCode.Code, decode(t, wrongCode).Code)
	if !env.alive("mfa", tok) {
		t.Fatal("a failed passkey finish spent the parked token; a wrong TOTP code does not")
	}
	if n := len(env.sessions(userA)); n != 0 {
		t.Fatalf("%d sessions after refusals", n)
	}
	// The ceremony itself is single use: the same response cannot be retried.
	a.origin = testPortalOrigin
	wantRefusal(t, "spent ceremony", env.finish("mfa", tok, b.Ceremony, a.get(b.Options)),
		http.StatusBadRequest, errcode.NumInvalidMFACode)

	b = env.begin("mfa", tok)
	if w := env.finish("mfa", tok, b.Ceremony, a.get(b.Options)); w.Code != http.StatusOK {
		t.Fatalf("retry on the kept token: %d %s", w.Code, w.Body.String())
	}
}

// The kept token does not mean unlimited guesses: failures on it, passkey and
// TOTP alike, count on one limiter, and once it locks nothing on that token
// gets through, a correct answer included.
func TestFederatedKeptTokenIsBoundedByTheLimiter(t *testing.T) {
	for _, step := range []string{"mfa", "link"} {
		t.Run(step, func(t *testing.T) {
			env := newFedEnv(t, true)
			env.totp.enrolled[userA] = true
			a, _ := env.register(userA, bindA)
			tok := env.parkMFA(userA)
			if step == "link" {
				tok = env.parkLink(userA)
			}
			last := env.begin(step, tok)
			locked := 0
			for i := 0; i < wrongTries; i++ {
				var w *httptest.ResponseRecorder
				if i%2 == 0 {
					w = env.finish(step, tok, "no-such-ceremony", []byte(`{}`))
				} else {
					w = env.code(step, tok, "000000")
				}
				if w.Code == http.StatusTooManyRequests {
					locked++
				}
			}
			if locked != 1 {
				t.Fatalf("%d of %d attempts were locked out, want exactly the last", locked, wrongTries)
			}
			wantRefusal(t, "good passkey while locked", env.finish(step, tok, last.Ceremony, a.get(last.Options)),
				http.StatusTooManyRequests, errcode.NumTooManyAttempts)
			wantRefusal(t, "good code while locked", env.code(step, tok, goodTOTP),
				http.StatusTooManyRequests, errcode.NumTooManyAttempts)
			wantRefusal(t, "begin while locked",
				do(env.r, http.MethodPost, extBase+"/"+step+"/webauthn/begin", map[string]string{"token": tok}),
				http.StatusTooManyRequests, errcode.NumTooManyAttempts)
			if len(env.sessions(userA)) != 0 || len(env.binds) != 0 {
				t.Fatal("a locked-out token produced a session or a binding")
			}
		})
	}
}

// A ceremony finishes only the step it was begun for. The kind is checked on
// its own (same user, namespace and binding string), so the separation does
// not rest on the binding prefixes alone.
func TestFederatedCeremoniesAreTheirOwnKind(t *testing.T) {
	f := newFixture(t)
	a, _ := f.register(userA, bindA)
	const bind = "same-binding"
	type run struct {
		begin  func() (*Begin, error)
		finish func(tok string, body []byte) error
	}
	fed := func(kind string) run {
		return run{
			begin: func() (*Begin, error) { return f.svc.BeginFederated(f.ctx, kind, nsPortal, userA, bind) },
			finish: func(tok string, body []byte) error {
				return f.svc.FinishFederated(f.ctx, kind, nsPortal, userA, bind, tok, body)
			},
		}
	}
	kinds := map[string]run{
		// Login MFA and step-up share BeginLogin/FinishLogin.
		"login": {
			begin: func() (*Begin, error) { return f.svc.BeginLogin(f.ctx, nsPortal, userA, bind) },
			finish: func(tok string, body []byte) error {
				return f.svc.FinishLogin(f.ctx, nsPortal, userA, bind, tok, body)
			},
		},
		"ext_mfa":  fed(KindFederatedMFA),
		"ext_link": fed(KindFederatedLink),
	}
	for from, x := range kinds {
		for to, y := range kinds {
			b, err := x.begin()
			if err != nil {
				t.Fatalf("%s begin: %v", from, err)
			}
			a.count++
			err = y.finish(b.Ceremony, a.get(b.Options))
			if from == to && err != nil {
				t.Errorf("%s: own ceremony refused: %v", from, err)
			}
			if from != to && !errors.Is(err, ErrCeremonyInvalid) {
				t.Errorf("%s ceremony finishing %s: %v, want ErrCeremonyInvalid", from, to, err)
			}
		}
	}
	// Only the two federated kinds can be begun this way.
	if _, err := f.svc.BeginFederated(f.ctx, "register", nsPortal, userA, bind); err == nil {
		t.Error("BeginFederated accepted a foreign kind")
	}
}

// The same through the engine and the routes: a local login-MFA or step-up
// ceremony, or one begun for another parked token, cannot finish this one.
func TestFederatedFinishRefusesForeignCeremonies(t *testing.T) {
	env := newFedEnv(t, true)
	a, _ := env.register(userA, bindA)
	tok, other, link := env.parkMFA(userA), env.parkMFA(userA), env.parkLink(userA)

	stepC, stepO, err := env.eng.BeginPasskeyStepUp(env.ctx, nsPortal, "sid-1", userA, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	stepOpts, _ := json.Marshal(stepO)
	for name, b := range map[string]beginBody{
		"step-up":            {Ceremony: stepC, Options: stepOpts},
		"another ext_mfa":    env.begin("mfa", other),
		"ext_link":           env.begin("link", link),
		"unknown ceremonies": {Ceremony: "nope", Options: stepOpts},
	} {
		a.count++
		wantRefusal(t, name, env.finish("mfa", tok, b.Ceremony, a.get(b.Options)),
			http.StatusBadRequest, errcode.NumInvalidMFACode)
	}
	// And back: a federated ceremony is no step-up.
	b := env.begin("mfa", tok)
	a.count++
	if err := env.eng.VerifyPasskeyStepUp(env.ctx, nsPortal, "sid-1", userA, "192.0.2.1", b.Ceremony, a.get(b.Options)); !errors.Is(err, authn.ErrMFAVerifyFailed) {
		t.Fatalf("ext_mfa ceremony finishing a step-up: %v", err)
	}
	if len(env.sessions(userA)) != 0 {
		t.Fatal("a foreign ceremony produced a session")
	}
}

// The account is the parked one, whatever the request carries.
func TestFederatedMFAOtherUsersPasskeyRefused(t *testing.T) {
	env := newFedEnv(t, true)
	env.register(userA, bindA)
	bKey, _ := env.register(userB, bindB)
	bKey.count = 1
	tok := env.parkMFA(userA)
	b := env.begin("mfa", tok)
	w := do(env.r, http.MethodPost, extBase+"/mfa/webauthn/finish", map[string]any{
		"token": tok, "ceremony": b.Ceremony, "credential": json.RawMessage(bKey.get(b.Options)),
		"user_id": userB,
	})
	wantRefusal(t, "B's passkey on A's parked login", w, http.StatusBadRequest, errcode.NumInvalidMFACode)
	if len(env.sessions(userA))+len(env.sessions(userB)) != 0 {
		t.Fatal("a session was minted")
	}
}

// Without the capability nothing is offered, the passkey routes refuse
// instead of crashing, and the TOTP path is what it was.
func TestFederatedPasskeyNotWired(t *testing.T) {
	env := newFedEnv(t, false)
	env.totp.enrolled[userA] = true
	env.register(userA, bindA)
	tok, link := env.parkMFA(userA), env.parkLink(userA)
	if got := env.methods(tok); !reflect.DeepEqual(got, []string{"totp"}) {
		t.Fatalf("mfa_methods = %v", got)
	}
	if env.linkOffers(link) {
		t.Fatal("link preview offers a passkey")
	}
	for step, tk := range map[string]string{"mfa": tok, "link": link} {
		wantRefusal(t, step+" begin", do(env.r, http.MethodPost, extBase+"/"+step+"/webauthn/begin", map[string]string{"token": tk}),
			http.StatusForbidden, errcode.NumPasskeyUnavailable)
		wantRefusal(t, step+" finish", env.finish(step, tk, "c", []byte(`{}`)),
			http.StatusForbidden, errcode.NumPasskeyUnavailable)
		if w := env.code(step, tk, goodTOTP); w.Code != http.StatusOK {
			t.Fatalf("%s TOTP: %d %s", step, w.Code, w.Body.String())
		}
	}
}

func (e *fedEnv) linkOffers(tok string) bool {
	e.t.Helper()
	w := do(e.r, http.MethodGet, extBase+"/link/preview?token="+tok, nil)
	var b struct {
		Passkey bool `json:"passkey"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(decode(e.t, w).Data, &b) != nil {
		e.t.Fatalf("preview: %d %s", w.Code, w.Body.String())
	}
	return b.Passkey
}

// The matched account's own passkey links the identity to that account;
// another account's does not, and leaves the token for a retry.
func TestFederatedLinkWithPasskey(t *testing.T) {
	env := newFedEnv(t, true)
	a, _ := env.register(userA, bindA)
	bKey, _ := env.register(userB, bindB)
	a.count, bKey.count = 1, 1
	tok := env.parkLink(userA)

	b := env.begin("link", tok)
	if !env.alive("link", tok) || len(env.binds) != 0 {
		t.Fatal("begin consumed the token or wrote a binding")
	}
	wantRefusal(t, "another account's passkey", env.finish("link", tok, b.Ceremony, bKey.get(b.Options)),
		http.StatusBadRequest, errcode.NumInvalidMFACode)
	if len(env.binds) != 0 || len(env.sessions(userA))+len(env.sessions(userB)) != 0 {
		t.Fatal("a refused proof wrote a binding or a session")
	}
	if !env.alive("link", tok) {
		t.Fatal("a refused passkey spent the link token; a wrong TOTP code does not")
	}

	b = env.begin("link", tok)
	if w := env.finish("link", tok, b.Ceremony, a.get(b.Options)); w.Code != http.StatusOK {
		t.Fatalf("link finish: %d %s", w.Code, w.Body.String())
	}
	if len(env.binds) != 1 || env.binds[0].UserID != userA || env.binds[0].ExternalID != "ext-1" || !env.binds[0].LinkedAtLogin {
		t.Fatalf("binds = %+v", env.binds)
	}
	if len(env.sessions(userA)) != 1 || len(env.sessions(userB)) != 0 {
		t.Fatal("the session is not the matched account's")
	}
	if env.alive("link", tok) {
		t.Fatal("link token survived the binding")
	}
}

// Begin and preview answer the same whether or not the matched account holds
// a passkey, and never list its credentials: someone who has proved nothing
// must not learn that from them. The refused finish is the same too.
func TestFederatedLinkBeginIsNoOracle(t *testing.T) {
	env := newFedEnv(t, true)
	env.register(userA, bindA) // userB holds none
	stranger := newVAuthenticator(t, testRPID, testPortalOrigin)
	stranger.handle = []byte("0123456789012345678901234567890123456789012345678901234567890123")

	shape := func(user int64) (map[string]any, string) {
		tok := env.parkLink(user)
		if !env.linkOffers(tok) {
			t.Fatalf("user %d: link passkey not offered", user)
		}
		b := env.begin("link", tok)
		var opts struct {
			PublicKey map[string]any `json:"publicKey"`
		}
		if err := json.Unmarshal(b.Options, &opts); err != nil {
			t.Fatal(err)
		}
		if opts.PublicKey["challenge"] == "" {
			t.Fatal("no challenge")
		}
		if _, listed := opts.PublicKey["allowCredentials"]; listed {
			t.Fatalf("user %d: begin lists credentials: %s", user, b.Options)
		}
		delete(opts.PublicKey, "challenge")
		w := env.finish("link", tok, b.Ceremony, stranger.get(b.Options))
		var e map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &e)
		return opts.PublicKey, http.StatusText(w.Code) + "/" + jsonOf(e["code"]) + "/" + jsonOf(e["message"])
	}
	withKey, refusalWith := shape(userA)
	without, refusalWithout := shape(userB)
	if !reflect.DeepEqual(withKey, without) {
		t.Fatalf("begin differs by account:\nwith    %v\nwithout %v", withKey, without)
	}
	if refusalWith != refusalWithout {
		t.Fatalf("finish refusal differs by account: %q vs %q", refusalWith, refusalWithout)
	}
}

func jsonOf(v any) string { b, _ := json.Marshal(v); return string(b) }

// A session under the mandatory-enrolment gate reaches the passkey list and
// registration in both namespaces, stays blocked elsewhere, and has its flag
// cleared once the passkey is registered. The session must have proved the
// password, which a password login does.
func TestEnrolPendingSessionRegistersAPasskey(t *testing.T) {
	for _, tc := range []struct{ name, ns, cookie string }{
		{"portal", nsPortal, authn.CookiePortal},
		{"console", nsConsole, authn.CookieConsole},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gin.SetMode(gin.TestMode)
			f := newFixture(t)
			mgr := session.NewManager(f.rdb, 30*time.Minute, 12*time.Hour)
			sess, err := mgr.Create(f.ctx, tc.ns, userA, testTenant, "ip", "ua", "password")
			if err != nil {
				t.Fatal(err)
			}
			if err := mgr.SetEnrollPending(f.ctx, tc.ns, sess.ID, true); err != nil {
				t.Fatal(err)
			}
			r := gin.New()
			g := r.Group("/api/v1/" + tc.name)
			g.Use(func(c *gin.Context) { c.Request = c.Request.WithContext(f.ctx); c.Next() })
			g.Use(authn.AuthMiddleware(mgr, tc.ns))
			g.Use(authn.EnrollGateMiddleware(authn.EnrollGateDeps{Namespace: tc.ns, SessionMgr: mgr, HasMFA: f.svc.Has}))
			g.GET("/profile", func(c *gin.Context) { c.Status(http.StatusOK) })
			NewSelfHandler(f.svc, SelfDeps{
				Namespace: tc.ns,
				HasMFA:    f.svc.Has,
				StepUpFresh: func(c *gin.Context) bool {
					s, err := mgr.Get(c.Request.Context(), tc.ns, sess.ID)
					if err != nil {
						return false
					}
					has, err := f.svc.Has(c.Request.Context(), userA)
					return err == nil && s.StepUpFresh(time.Now(), time.Minute, has)
				},
				HasLocalPassword: func(context.Context, int64, int64) (bool, error) { return true, nil },
				ClearOtherStepUps: func(ctx context.Context, userID int64, keep string) {
					if err := mgr.ClearStepUpOfOthers(ctx, userID, keep); err != nil {
						t.Errorf("clear: %v", err)
					}
				},
			}).Register(g)

			base := "/api/v1/" + tc.name
			cookie := tc.cookie + "=" + sess.ID
			call := func(method, path string, body any) *httptest.ResponseRecorder {
				return do(r, method, base+path, body, "Cookie", cookie)
			}
			if w := call(http.MethodGet, "/profile", nil); w.Code != http.StatusForbidden || decode(t, w).Code != authn.CodeMFAEnrollRequired {
				t.Fatalf("pending session reached /profile: %d %s", w.Code, w.Body.String())
			}
			if w := call(http.MethodGet, "/security/mfa/passkeys", nil); w.Code != http.StatusOK {
				t.Fatalf("list: %d %s", w.Code, w.Body.String())
			}
			// Pending is not a proof: until the password was proved on this
			// session, enrolment asks for it.
			w := call(http.MethodPost, "/security/mfa/passkeys/register/begin", nil)
			if w.Code != http.StatusForbidden || decode(t, w).Code != errcode.NumStepUpRequiredNum {
				t.Fatalf("begin without a password proof: %d %s", w.Code, w.Body.String())
			}
			if err := mgr.MarkPasswordVerified(f.ctx, tc.ns, sess.ID); err != nil {
				t.Fatal(err)
			}
			other, err := mgr.Create(f.ctx, nsConsole, userA, testTenant, "ip", "ua", "password")
			if err != nil {
				t.Fatal(err)
			}
			if err := mgr.MarkMFAVerified(f.ctx, nsConsole, other.ID); err != nil {
				t.Fatal(err)
			}
			w = call(http.MethodPost, "/security/mfa/passkeys/register/begin", nil)
			if w.Code != http.StatusOK {
				t.Fatalf("begin: %d %s", w.Code, w.Body.String())
			}
			var b beginBody
			_ = json.Unmarshal(decode(t, w).Data, &b)
			key := newVAuthenticator(t, testRPID, testPortalOrigin)
			w = call(http.MethodPost, "/security/mfa/passkeys/register/finish",
				map[string]any{"ceremony": b.Ceremony, "credential": json.RawMessage(key.create(b.Options))})
			if w.Code != http.StatusOK {
				t.Fatalf("finish: %d %s", w.Code, w.Body.String())
			}
			if w := call(http.MethodGet, "/profile", nil); w.Code != http.StatusOK {
				t.Fatalf("gate still closed after enrolling: %d %s", w.Code, w.Body.String())
			}
			s, err := mgr.Get(f.ctx, tc.ns, sess.ID)
			if err != nil || s.MFAEnrollPending {
				t.Fatalf("pending flag not cleared: %+v %v", s, err)
			}
			if s.StepUpFresh(time.Now(), time.Hour, true) {
				t.Fatal("first-factor enrolment opened the step-up window")
			}
			if o, err := mgr.Get(f.ctx, nsConsole, other.ID); err != nil || o.MFAVerifiedAt != nil {
				t.Fatalf("another session kept its step-up past the first factor: %+v %v", o, err)
			}
		})
	}
}

// A factor-less account outside forced enrolment: a stale session is asked
// for the password at begin AND at finish; a fresh one may enrol; an account
// with no usable password has nothing to be asked for.
func TestFirstPasskeyNeedsAPasswordStepUp(t *testing.T) {
	const beginPath, finishPath = "/security/mfa/passkeys/register/begin", "/security/mfa/passkeys/register/finish"
	env := newSelfEnv(t, userA, "sid-a")
	env.fresh = false

	for _, pending := range []bool{false, true} { // the enrolment flag is no exemption
		env.enrolPending = pending
		wantRefusal(t, "stale begin", do(env.r, http.MethodPost, beginPath, nil), http.StatusForbidden, errcode.NumStepUpRequiredNum)
	}

	// Begun inside the window, finished after it lapsed.
	env.fresh = true
	w := do(env.r, http.MethodPost, beginPath, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("fresh begin: %d %s", w.Code, w.Body.String())
	}
	var b beginBody
	_ = json.Unmarshal(decode(t, w).Data, &b)
	env.fresh = false
	key := newVAuthenticator(t, testRPID, testPortalOrigin)
	body := map[string]any{"ceremony": b.Ceremony, "credential": json.RawMessage(key.create(b.Options))}
	wantRefusal(t, "stale finish", do(env.r, http.MethodPost, finishPath, body), http.StatusForbidden, errcode.NumStepUpRequiredNum)
	if n, _ := env.f.repo.CountByUser(env.f.ctx, userA); n != 0 {
		t.Fatal("a refused finish stored a passkey")
	}

	// The refusal came before the ceremony was spent, so the SPA's single
	// retry after the prompt works with the same body.
	env.fresh = true
	if w := do(env.r, http.MethodPost, finishPath, body); w.Code != http.StatusOK {
		t.Fatalf("finish retried after step-up: %d %s", w.Code, w.Body.String())
	}
	if !reflect.DeepEqual(env.cleared, []string{"sid-a"}) {
		t.Fatalf("first factor kept other sessions' step-up: cleared %v", env.cleared)
	}

	none := newSelfEnv(t, userB, "sid-b")
	none.fresh, none.hasPassword = false, false
	if _, w := none.registerHTTP(t, nil); w.Code != http.StatusOK {
		t.Fatalf("no-password account: %d %s", w.Code, w.Body.String())
	}
	// The missing password exempts the FIRST factor only.
	wantRefusal(t, "no password, second passkey, stale", do(none.r, http.MethodPost, beginPath, nil), http.StatusForbidden, errcode.NumStepUpRequiredNum)
}
