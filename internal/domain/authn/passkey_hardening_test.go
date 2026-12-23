package authn

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/imkerbos/mxid/pkg/session"
)

// An internal failure behind FinishLogin (store down, DB error) is neither a
// wrong answer nor a success: no session, no step-up stamp, no limiter strike,
// and the client sees a 5xx.
func TestPasskeyInternalFinishErrorIsNeverSuccess(t *testing.T) {
	errDB := errors.New("db down")

	t.Run("login mfa", func(t *testing.T) {
		pk := &stubPasskeys{has: true, available: true, finishErr: errDB}
		env := newPasskeyEnv(t, false, pk)
		resp, err := env.engine.VerifyPasskeyMFA(context.Background(), session.NamespacePortal, env.challenge(t), "c", []byte(`{}`))
		if err == nil || resp != nil {
			t.Fatalf("internal error completed the login: %+v %v", resp, err)
		}
		if errors.Is(err, ErrMFAVerifyFailed) {
			t.Fatalf("internal error counted as a wrong answer: %v", err)
		}
		w := env.route(http.MethodPost, "/mfa/webauthn/finish", `{"challenge":"`+env.challenge(t)+`","ceremony":"c","credential":{}}`)
		if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), `"session_id"`) {
			t.Fatalf("finish: %d %s", w.Code, w.Body.String())
		}
	})

	t.Run("step-up", func(t *testing.T) {
		pk := &stubPasskeys{has: true, available: true, finishErr: errDB}
		env := newPasskeyEnv(t, false, pk)
		if err := env.engine.VerifyPasskeyStepUp(context.Background(), session.NamespacePortal, env.sid, 1, "192.0.2.1", "c", []byte(`{}`)); err == nil || errors.Is(err, ErrMFAVerifyFailed) {
			t.Fatalf("VerifyPasskeyStepUp = %v", err)
		}
		w := env.route(http.MethodPost, "/step-up/webauthn/finish", `{"ceremony":"c","credential":{}}`)
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("finish: %d %s", w.Code, w.Body.String())
		}
		if env.fresh(t) {
			t.Fatal("an internal error stamped the session as stepped-up")
		}
	})
}

// The relying party can stop resolving between begin and finish. That is the
// same 403 "passkeys unavailable" begin answers, not a 5xx.
func TestPasskeyUnavailableAtFinishIs403(t *testing.T) {
	for _, tc := range []struct{ name, path, body string }{
		{"login mfa", "/mfa/webauthn/finish", ""},
		{"step-up", "/step-up/webauthn/finish", `{"ceremony":"c","credential":{}}`},
	} {
		pk := &stubPasskeys{has: true, available: true, finishErr: ErrPasskeyUnavailable}
		env := newPasskeyEnv(t, false, pk)
		body := tc.body
		if body == "" {
			body = `{"challenge":"` + env.challenge(t) + `","ceremony":"c","credential":{}}`
		}
		w := env.route(http.MethodPost, tc.path, body)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"code":40336`) {
			t.Fatalf("%s: %d %s", tc.name, w.Code, w.Body.String())
		}
		if env.fresh(t) {
			t.Fatalf("%s: stamped the session", tc.name)
		}
	}
}

// A challenge minted for the portal cannot be answered on the console: the
// assertion is never even checked.
func TestVerifyPasskeyMFAWrongNamespaceRefused(t *testing.T) {
	pk := &stubPasskeys{has: true, available: true}
	env := newPasskeyEnv(t, false, pk)
	resp, err := env.engine.VerifyPasskeyMFA(context.Background(), session.NamespaceConsole, env.challenge(t), "c", []byte(`{}`))
	if !errors.Is(err, ErrMFAChallengeNotFound) || resp != nil {
		t.Fatalf("console finish with a portal challenge: %+v %v", resp, err)
	}
	if pk.finishes != 0 {
		t.Fatalf("the assertion reached the verifier (%d calls)", pk.finishes)
	}
}

// The binding is what keeps a ceremony begun for one purpose from finishing
// another: login MFA (keyed by the challenge) and step-up (keyed by the
// session) must never produce the same binding for the same value.
func TestPasskeyBindingsAreDisjoint(t *testing.T) {
	if got := stepUpBinding("v"); got != "stepup:v" {
		t.Fatalf("stepUpBinding = %q", got)
	}
	if got := mfaBinding("v"); got != "mfa:v" {
		t.Fatalf("mfaBinding = %q", got)
	}
	seen := map[string]string{}
	for name, b := range map[string]string{
		"step-up":   stepUpBinding("v"),
		"login MFA": mfaBinding("v"),
		"ext_mfa":   federatedBinding(PasskeyPurposeFederatedMFA, "v"),
		"ext_link":  federatedBinding(PasskeyPurposeFederatedLink, "v"),
	} {
		if other, dup := seen[b]; dup {
			t.Fatalf("%s and %s bindings collide: %q", name, other, b)
		}
		seen[b] = name
	}
}

// Recovery path: a passkey-only account may step up with one of its backup
// codes (the codes predate the session; minting new ones is itself step-up
// gated). A wrong code is refused and leaves the session unstamped.
func TestPasskeyOnlyStepUpAcceptsABackupCode(t *testing.T) {
	pk := &stubPasskeys{has: true, available: true}
	env := newPasskeyEnv(t, false, pk)
	env.mfa.backup = "ABCD-EFGH"
	if w := env.route(http.MethodPost, "/step-up", `{"code":"WRONG-CODE"}`); w.Code == http.StatusOK || env.fresh(t) {
		t.Fatalf("wrong backup code: %d %s", w.Code, w.Body.String())
	}
	if w := env.route(http.MethodPost, "/step-up", `{"code":"ABCD-EFGH"}`); w.Code != http.StatusOK {
		t.Fatalf("backup code: %d %s", w.Code, w.Body.String())
	}
	if !env.fresh(t) {
		t.Fatal("backup-code step-up did not stamp the session")
	}
}
