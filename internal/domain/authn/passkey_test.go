package authn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/session"
)

var errStubRefused = errors.New("stub: assertion refused")

// stubPasskeys is the passkey domain seen through the engine's seam.
type stubPasskeys struct {
	has       bool
	hasErr    error
	available bool
	finishErr error
	bindings  []string
	// namespaces are the ones federated ceremonies ran in.
	namespaces []string
	// asked are the namespaces availability was asked for.
	asked    []string
	finishes int
}

func (s *stubPasskeys) Has(context.Context, int64) (bool, error) { return s.has, s.hasErr }
func (s *stubPasskeys) Available(_ context.Context, ns string) bool {
	s.asked = append(s.asked, ns)
	return s.available
}
func (s *stubPasskeys) BeginLogin(_ context.Context, _ string, _ int64, binding string) (string, any, error) {
	s.bindings = append(s.bindings, binding)
	return "ceremony-1", map[string]any{"publicKey": map[string]any{"challenge": "c"}}, nil
}
func (s *stubPasskeys) FinishLogin(_ context.Context, _ string, _ int64, binding, _ string, _ []byte) error {
	s.bindings = append(s.bindings, binding)
	s.finishes++
	return s.finishErr
}
func (s *stubPasskeys) IsVerificationFailure(err error) bool { return errors.Is(err, errStubRefused) }
func (s *stubPasskeys) BeginFederated(_ context.Context, _, ns string, _ int64, binding string) (string, any, error) {
	s.namespaces = append(s.namespaces, ns)
	s.bindings = append(s.bindings, binding)
	return "ceremony-f", map[string]any{"publicKey": map[string]any{"challenge": "c"}}, nil
}
func (s *stubPasskeys) FinishFederated(_ context.Context, _, ns string, _ int64, binding, _ string, _ []byte) error {
	s.namespaces = append(s.namespaces, ns)
	s.bindings = append(s.bindings, binding)
	s.finishes++
	return s.finishErr
}

func newPasskeyEnv(t *testing.T, totp bool, pk *stubPasskeys) *portalStepUpEnv {
	t.Helper()
	env := newPortalStepUpEnv(t, "Sup3rSecret!", totp)
	if pk != nil {
		env.engine.SetPasskeyVerifier(pk)
	}
	return env
}

func (e *portalStepUpEnv) route(method, path, body string) *httptest.ResponseRecorder {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/step-up", e.handler.stepUpMethodHandler(session.NamespacePortal, CookiePortal))
	r.POST("/step-up", e.handler.stepUpHandler(session.NamespacePortal, CookiePortal))
	r.POST("/step-up/webauthn/begin", e.handler.passkeyStepUpBeginHandler(session.NamespacePortal, CookiePortal))
	r.POST("/step-up/webauthn/finish", e.handler.passkeyStepUpFinishHandler(session.NamespacePortal, CookiePortal))
	r.POST("/mfa/webauthn/begin", e.handler.passkeyMFABeginHandler(session.NamespacePortal))
	r.POST("/mfa/webauthn/finish", e.handler.passkeyMFAFinishHandler(session.NamespacePortal, CookiePortal))
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: CookiePortal, Value: e.sid})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func stepUpMethodBody(t *testing.T, w *httptest.ResponseRecorder) StepUpMethodResponse {
	t.Helper()
	var env struct {
		Data StepUpMethodResponse `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("%s: %v", w.Body.String(), err)
	}
	return env.Data
}

func TestHasMFACountsPasskeys(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		totp bool
		pk   *stubPasskeys
		want bool
		err  bool
	}{
		{"totp only, no passkey domain", true, nil, true, false},
		{"totp only", true, &stubPasskeys{}, true, false},
		{"passkey only", false, &stubPasskeys{has: true}, true, false},
		{"neither", false, &stubPasskeys{}, false, false},
		{"passkey lookup fails", false, &stubPasskeys{hasErr: errors.New("db down")}, false, true},
	} {
		env := newPasskeyEnv(t, tc.totp, tc.pk)
		got, err := env.engine.HasMFA(ctx, 1)
		if got != tc.want || (err != nil) != tc.err {
			t.Errorf("%s: HasMFA = %v, %v", tc.name, got, err)
		}
	}
}

// A TOTP account sees exactly what it saw before passkeys, whatever else it holds.
func TestStepUpTOTPAccountUnchanged(t *testing.T) {
	for _, pk := range []*stubPasskeys{nil, {}, {has: true, available: true}} {
		env := newPasskeyEnv(t, true, pk)
		if m := env.engine.StepUpMethod(context.Background(), 1, 1); m != StepUpMethodTOTP {
			t.Fatalf("StepUpMethod = %q", m)
		}
		got := stepUpMethodBody(t, env.route(http.MethodGet, "/step-up", ""))
		if got.Method != StepUpMethodTOTP || got.Methods[0] != StepUpMethodTOTP {
			t.Fatalf("GET /step-up = %+v", got)
		}
		if w := env.route(http.MethodPost, "/step-up", `{"code":"123456"}`); w.Code != http.StatusOK {
			t.Fatalf("totp step-up: %d %s", w.Code, w.Body.String())
		}
		if w := env.route(http.MethodPost, "/step-up", `{"password":"Sup3rSecret!"}`); w.Code == http.StatusOK {
			t.Fatal("totp account downgraded to password")
		}
	}
}

func TestStepUpPasskeyOnlyAccount(t *testing.T) {
	pk := &stubPasskeys{has: true, available: true}
	env := newPasskeyEnv(t, false, pk)
	got := stepUpMethodBody(t, env.route(http.MethodGet, "/step-up", ""))
	if got.Method != StepUpMethodWebAuthn || !got.Passkey || len(got.Methods) != 1 || got.Methods[0] != StepUpMethodWebAuthn {
		t.Fatalf("GET /step-up = %+v", got)
	}
	// The password it typed at login cannot replace the factor.
	w := env.route(http.MethodPost, "/step-up", `{"password":"Sup3rSecret!"}`)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"code":40337`) {
		t.Fatalf("password step-up for passkey account: %d %s", w.Code, w.Body.String())
	}
	if env.fresh(t) {
		t.Fatal("refused step-up stamped the session")
	}
	if w := env.route(http.MethodPost, "/step-up/webauthn/begin", `{}`); w.Code != http.StatusOK {
		t.Fatalf("begin: %d %s", w.Code, w.Body.String())
	}
	if w := env.route(http.MethodPost, "/step-up/webauthn/finish", `{"ceremony":"ceremony-1","credential":{}}`); w.Code != http.StatusOK {
		t.Fatalf("finish: %d %s", w.Code, w.Body.String())
	}
	if !env.fresh(t) {
		t.Fatal("passkey step-up must stamp the session")
	}
	if pk.bindings[0] != stepUpBinding(env.sid) || pk.bindings[1] != stepUpBinding(env.sid) {
		t.Fatalf("step-up ceremony not bound to the session: %v", pk.bindings)
	}

	// Lookup failure: no silent downgrade to the password.
	env2 := newPasskeyEnv(t, false, &stubPasskeys{hasErr: errors.New("db down")})
	if m := env2.engine.StepUpMethod(context.Background(), 1, 1); m != StepUpMethodNone {
		t.Fatalf("passkey lookup error: StepUpMethod = %q", m)
	}
}

func TestStepUpPasskeyUnavailableSurface(t *testing.T) {
	env := newPasskeyEnv(t, false, &stubPasskeys{has: true, available: false})
	got := stepUpMethodBody(t, env.route(http.MethodGet, "/step-up", ""))
	if got.Passkey || len(got.Methods) != 0 {
		t.Fatalf("unavailable surface offers passkey: %+v", got)
	}
	w := env.route(http.MethodPost, "/step-up/webauthn/begin", `{}`)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"code":40336`) {
		t.Fatalf("begin on unavailable surface: %d %s", w.Code, w.Body.String())
	}
}

func TestPasskeyStepUpFailuresHitLimiter(t *testing.T) {
	pk := &stubPasskeys{has: true, available: true, finishErr: errStubRefused}
	env := newPasskeyEnv(t, false, pk)
	for i := 0; i < mfaFailThreshold; i++ {
		w := env.route(http.MethodPost, "/step-up/webauthn/finish", `{"ceremony":"c","credential":{}}`)
		if w.Code != http.StatusForbidden {
			t.Fatalf("failure %d: %d %s", i, w.Code, w.Body.String())
		}
	}
	w := env.route(http.MethodPost, "/step-up/webauthn/finish", `{"ceremony":"c","credential":{}}`)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("after %d failures: %d %s", mfaFailThreshold, w.Code, w.Body.String())
	}
	if pk.finishes != mfaFailThreshold {
		t.Fatalf("locked-out attempt still reached the verifier (%d calls)", pk.finishes)
	}
	if env.fresh(t) {
		t.Fatal("failed step-up stamped the session")
	}
}

func (e *portalStepUpEnv) challenge(t *testing.T) string {
	t.Helper()
	tok, err := e.engine.issueMFAChallenge(context.Background(), &mfaChallengePayload{
		UserID: 1, TenantID: 1, Username: "alice", AuthType: LocalProviderType,
		Namespace: session.NamespacePortal, ClientIP: "192.0.2.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestPasskeyLoginMFA(t *testing.T) {
	pk := &stubPasskeys{has: true, available: true}
	env := newPasskeyEnv(t, false, pk)

	// A passkey-only account is asked for MFA, offered webauthn only.
	resp, err := env.engine.Login(context.Background(), &AuthRequest{
		TenantID: 1, AuthType: LocalProviderType, ClientIP: "192.0.2.1",
		Credentials: map[string]string{"username": "alice", "password": "Sup3rSecret!"},
	}, session.NamespacePortal)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.MFARequired || len(resp.MFAMethods) != 1 || resp.MFAMethods[0] != MFAMethodWebAuthn || resp.SessionID != "" {
		t.Fatalf("login = %+v", resp)
	}

	chal := resp.Challenge
	if w := env.route(http.MethodPost, "/mfa/webauthn/begin", `{"challenge":"`+chal+`"}`); w.Code != http.StatusOK {
		t.Fatalf("begin: %d %s", w.Code, w.Body.String())
	}
	// Begin did not spend the challenge; the same token finishes the login.
	w := env.route(http.MethodPost, "/mfa/webauthn/finish", `{"challenge":"`+chal+`","ceremony":"ceremony-1","credential":{}}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"session_id"`) {
		t.Fatalf("finish: %d %s", w.Code, w.Body.String())
	}
	// A passkey asked for by the login is still the login, not a step-up.
	for _, ck := range w.Result().Cookies() {
		if ck.Name != CookiePortal {
			continue
		}
		s, err := env.engine.sessionMgr.Get(context.Background(), session.NamespacePortal, ck.Value)
		if err != nil || s.StepUpProof != session.StepUpProofLoginFactor {
			t.Fatalf("session %+v, %v", s, err)
		}
	}
	if pk.bindings[0] != mfaBinding(chal) || pk.bindings[1] != mfaBinding(chal) {
		t.Fatalf("ceremony not bound to the challenge: %v", pk.bindings)
	}
	// Single use.
	w = env.route(http.MethodPost, "/mfa/webauthn/finish", `{"challenge":"`+chal+`","ceremony":"ceremony-1","credential":{}}`)
	if w.Code == http.StatusOK {
		t.Fatal("challenge reused")
	}
}

func TestTOTPLoginOffersOnlyTOTP(t *testing.T) {
	for _, pk := range []*stubPasskeys{nil, {}, {has: true, available: false}} {
		env := newPasskeyEnv(t, true, pk)
		resp, err := env.engine.Login(context.Background(), &AuthRequest{
			TenantID: 1, AuthType: LocalProviderType, ClientIP: "192.0.2.1",
			Credentials: map[string]string{"username": "alice", "password": "Sup3rSecret!"},
		}, session.NamespacePortal)
		if err != nil {
			t.Fatal(err)
		}
		if !resp.MFARequired || len(resp.MFAMethods) != 1 || resp.MFAMethods[0] != "totp" {
			t.Fatalf("login = %+v", resp)
		}
		if _, err := env.engine.VerifyMFAChallenge(context.Background(), resp.Challenge, "123456"); err != nil {
			t.Fatalf("totp verify: %v", err)
		}
	}
}

func TestPasskeyLoginMFAFailuresHitLimiter(t *testing.T) {
	pk := &stubPasskeys{has: true, available: true, finishErr: errStubRefused}
	env := newPasskeyEnv(t, false, pk)
	for i := 0; i < mfaFailThreshold; i++ {
		chal := env.challenge(t)
		_, err := env.engine.VerifyPasskeyMFA(context.Background(), session.NamespacePortal, chal, "c", []byte(`{}`))
		if !errors.Is(err, ErrMFAVerifyFailed) {
			t.Fatalf("failure %d: %v", i, err)
		}
		// Consumed on failure, like a wrong TOTP code.
		if _, err := env.engine.peekMFAChallenge(context.Background(), chal); !errors.Is(err, ErrMFAChallengeNotFound) {
			t.Fatalf("challenge survived a failed passkey answer: %v", err)
		}
	}
	chal := env.challenge(t)
	_, err := env.engine.VerifyPasskeyMFA(context.Background(), session.NamespacePortal, chal, "c", []byte(`{}`))
	var rle *MFARateLimitError
	if !errors.As(err, &rle) {
		t.Fatalf("after %d failures: %v", mfaFailThreshold, err)
	}
	if _, _, err := env.engine.BeginPasskeyMFA(context.Background(), session.NamespacePortal, env.challenge(t)); !errors.As(err, &rle) {
		t.Fatalf("begin while locked: %v", err)
	}
	// The HTTP layer renders a refused passkey like a wrong code.
	pk2 := &stubPasskeys{has: true, available: true, finishErr: errStubRefused}
	env2 := newPasskeyEnv(t, false, pk2)
	w := env2.route(http.MethodPost, "/mfa/webauthn/finish", `{"challenge":"`+env2.challenge(t)+`","ceremony":"c","credential":{}}`)
	var body struct {
		Code int `json:"code"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if w.Code != http.StatusUnauthorized || body.Code != errcode.NumInvalidMFACode {
		t.Fatalf("refused passkey: %d %s", w.Code, w.Body.String())
	}
}

func TestPasskeyMFAWrongNamespaceRefused(t *testing.T) {
	env := newPasskeyEnv(t, false, &stubPasskeys{has: true, available: true})
	chal := env.challenge(t)
	if _, _, err := env.engine.BeginPasskeyMFA(context.Background(), session.NamespaceConsole, chal); !errors.Is(err, ErrMFAChallengeNotFound) {
		t.Fatalf("console begin with portal challenge: %v", err)
	}
}

// The enrolment gate reads the single HasMFA definition: a passkey-only user
// clears it, and once the last passkey is gone (no TOTP) the gate is back and
// only the MFA setup routes — passkey registration included — stay reachable.
func TestEnrollGateCountsPasskeys(t *testing.T) {
	pk := &stubPasskeys{has: true, available: true}
	env := newPasskeyEnv(t, false, pk)
	gate := func(pending bool) *gin.Engine {
		gin.SetMode(gin.TestMode)
		r := gin.New()
		grp := r.Group("/api/v1/portal")
		grp.Use(func(c *gin.Context) {
			c.Set(CtxUserID, int64(1))
			c.Set(CtxSessionID, env.sid)
			c.Set(CtxMFAEnrollPending, pending)
			c.Next()
		})
		grp.Use(EnrollGateMiddleware(EnrollGateDeps{
			Namespace: session.NamespacePortal, SessionMgr: env.mgr, HasMFA: env.engine.HasMFA,
		}))
		grp.GET("/apps", func(c *gin.Context) { c.Status(http.StatusOK) })
		grp.POST("/security/mfa/passkeys/register/begin", func(c *gin.Context) { c.Status(http.StatusOK) })
		return r
	}
	get := func(r *gin.Engine, method, path string) int {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		return w.Code
	}
	if code := get(gate(true), http.MethodGet, "/api/v1/portal/apps"); code != http.StatusOK {
		t.Fatalf("passkey-only pending session: %d, want the gate cleared", code)
	}
	pk.has = false
	if code := get(gate(true), http.MethodGet, "/api/v1/portal/apps"); code != http.StatusForbidden {
		t.Fatalf("no factor left: %d, want 403", code)
	}
	if code := get(gate(true), http.MethodPost, "/api/v1/portal/security/mfa/passkeys/register/begin"); code != http.StatusOK {
		t.Fatalf("passkey enrolment must pass the gate: %d", code)
	}
	// With no factor the next login creates a session straight away (the
	// enrol decider then flags it under an enforcing policy).
	resp, err := env.engine.Login(context.Background(), &AuthRequest{
		TenantID: 1, AuthType: LocalProviderType, ClientIP: "192.0.2.1",
		Credentials: map[string]string{"username": "alice", "password": "Sup3rSecret!"},
	}, session.NamespacePortal)
	if err != nil || resp.MFARequired || resp.SessionID == "" {
		t.Fatalf("login with no factor: %+v %v", resp, err)
	}
}

// backup_codes hides the backup-code input only when the server knows there is
// no code left. Not knowing (a failed lookup, or none wired) must keep it.
func TestStepUpReportsBackupCodes(t *testing.T) {
	count := func(n int, err error) BackupCodeCounter {
		return func(_ context.Context, userID int64) (int, error) {
			if userID != 1 {
				t.Errorf("asked for user %d, want the session's", userID)
			}
			return n, err
		}
	}
	for _, tc := range []struct {
		name    string
		counter BackupCodeCounter
		want    bool
		warns   int
	}{
		{"codes left", count(3, nil), true, 0},
		{"none left", count(0, nil), false, 0},
		{"lookup fails", count(0, errors.New("db down")), true, 1},
		{"not wired", nil, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newPasskeyEnv(t, false, &stubPasskeys{has: true, available: true})
			core, logs := observer.New(zap.DebugLevel)
			env.engine.SetLogger(zap.New(core))
			env.engine.SetBackupCodeCounter(tc.counter)

			w := env.route(http.MethodGet, "/step-up", "")
			if !strings.Contains(w.Body.String(), `"backup_codes":`) {
				t.Fatalf("field missing: %s", w.Body.String())
			}
			if got := stepUpMethodBody(t, w); got.BackupCodes != tc.want || got.Method != StepUpMethodWebAuthn {
				t.Fatalf("got %+v, want backup_codes %v", got, tc.want)
			}
			if logs.Len() != tc.warns {
				t.Fatalf("%d log entries, want %d", logs.Len(), tc.warns)
			}
		})
	}
}
