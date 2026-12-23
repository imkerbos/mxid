package authn

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"testing"

	"github.com/imkerbos/mxid/pkg/crypto"
	"github.com/imkerbos/mxid/pkg/session"
)

// The parked federated steps read the same factors the local login does, and
// a lookup error is an error, never "no passkey".
func TestFederatedMFAMethods(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		totp bool
		pk   *stubPasskeys
		want string
	}{
		{"totp", true, &stubPasskeys{available: true}, "totp"},
		{"passkey", false, &stubPasskeys{has: true, available: true}, "webauthn"},
		{"both", true, &stubPasskeys{has: true, available: true}, "totp,webauthn"},
		{"passkey without a relying party", false, &stubPasskeys{has: true}, ""},
		{"no passkey domain", true, nil, "totp"},
	} {
		got, err := newPasskeyEnv(t, tc.totp, tc.pk).engine.FederatedMFAMethods(ctx, 1)
		joined := ""
		for i, m := range got {
			if i > 0 {
				joined += ","
			}
			joined += m
		}
		if err != nil || joined != tc.want {
			t.Errorf("%s: %q %v, want %q", tc.name, joined, err, tc.want)
		}
	}
	if _, err := newPasskeyEnv(t, false, &stubPasskeys{hasErr: errors.New("db down")}).engine.FederatedMFAMethods(ctx, 1); err == nil {
		t.Error("lookup error read as no factor")
	}
}

// Failure kinds of a federated finish: only a refused assertion counts on the
// limiter; an internal error is neither a wrong answer nor a success; no
// relying party is its own answer; an unknown purpose reaches nothing.
func TestVerifyPasskeyFederatedFailures(t *testing.T) {
	ctx := context.Background()
	verify := func(env *portalStepUpEnv, purpose string) error {
		return env.engine.VerifyPasskeyFederated(ctx, purpose, "tok", 1, "192.0.2.1", "c", []byte(`{}`))
	}

	internal := newPasskeyEnv(t, false, &stubPasskeys{has: true, available: true, finishErr: errors.New("db down")})
	for i := 0; i <= mfaFailThreshold; i++ {
		err := verify(internal, PasskeyPurposeFederatedMFA)
		var rle *MFARateLimitError
		if err == nil || errors.Is(err, ErrMFAVerifyFailed) || errors.As(err, &rle) {
			t.Fatalf("internal error %d: %v", i, err)
		}
	}

	gone := newPasskeyEnv(t, false, &stubPasskeys{has: true, available: true, finishErr: ErrPasskeyUnavailable})
	if err := verify(gone, PasskeyPurposeFederatedLink); !errors.Is(err, ErrPasskeyUnavailable) {
		t.Fatalf("no relying party: %v", err)
	}

	pk := &stubPasskeys{has: true, available: true}
	bad := newPasskeyEnv(t, false, pk)
	if err := verify(bad, "login"); !errors.Is(err, ErrMFAVerifyFailed) || pk.finishes != 0 {
		t.Fatalf("unknown purpose: %v (%d finishes)", err, pk.finishes)
	}
	if _, _, err := bad.engine.BeginPasskeyFederated(ctx, "login", "tok", 1, "192.0.2.1"); err == nil {
		t.Fatal("begin accepted an unknown purpose")
	}
}

// passwordLookup answers the two lookups LocalPasswordStatus walks, each with
// its own result.
type passwordLookup struct {
	portalStepUpUser
	info    *UserInfo
	infoErr error
	auth    *UserAuth
	authErr error
}

func (u *passwordLookup) GetByID(context.Context, int64) (*UserInfo, error) { return u.info, u.infoErr }
func (u *passwordLookup) GetByUsername(context.Context, int64, string) (*UserAuth, error) {
	return u.auth, u.authErr
}

// The enrolment gate's password lookup reads the stored password state and
// fails closed: every way of not knowing is an error, never "no password",
// which would waive the password step-up.
func TestLocalPasswordStatus(t *testing.T) {
	ctx := context.Background()
	hash, err := crypto.HashPassword("Sup3rSecret!")
	if err != nil {
		t.Fatal(err)
	}
	info := &UserInfo{ID: 1, Username: "alice", Status: statusActive}
	dbDown := errors.New("db down")
	for _, tc := range []struct {
		name    string
		lookup  passwordLookup
		noLocal bool
		want    bool
		wantErr bool
		is      error
	}{
		{name: "with a password", lookup: passwordLookup{info: info, auth: &UserAuth{ID: 1, PasswordHash: hash}}, want: true},
		{name: "without a password", lookup: passwordLookup{info: info, auth: &UserAuth{ID: 1}}},
		{name: "user lookup fails", lookup: passwordLookup{infoErr: dbDown}, wantErr: true, is: dbDown},
		{name: "user not found", lookup: passwordLookup{}, wantErr: true},
		{name: "account lookup fails", lookup: passwordLookup{info: info, authErr: dbDown}, wantErr: true, is: dbDown},
		{name: "account not found", lookup: passwordLookup{info: info}, wantErr: true},
		{name: "another account's row", lookup: passwordLookup{info: info, auth: &UserAuth{ID: 2}}, wantErr: true},
		{name: "local provider missing", lookup: passwordLookup{info: info, auth: &UserAuth{ID: 1}}, noLocal: true, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newPortalStepUpEnv(t, "", false).engine
			e.userRepo = &tc.lookup
			e.providers = map[string]Provider{LocalProviderType: NewLocalProvider(&tc.lookup)}
			if tc.noLocal {
				e.providers = map[string]Provider{}
			}
			has, err := e.LocalPasswordStatus(ctx, 1, 1)
			if has != tc.want || (err != nil) != tc.wantErr || (tc.is != nil && !errors.Is(err, tc.is)) {
				t.Fatalf("= %v, %v", has, err)
			}
		})
	}
}

// Federated sign-ins land in the portal, so their ceremonies resolve the
// portal's relying party.
func TestFederatedCeremoniesUseThePortalNamespace(t *testing.T) {
	ctx := context.Background()
	pk := &stubPasskeys{has: true, available: true}
	env := newPasskeyEnv(t, false, pk)
	if _, _, err := env.engine.BeginPasskeyFederated(ctx, PasskeyPurposeFederatedMFA, "tok", 1, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if err := env.engine.VerifyPasskeyFederated(ctx, PasskeyPurposeFederatedMFA, "tok", 1, "192.0.2.1", "c", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if want := []string{session.NamespacePortal, session.NamespacePortal}; !slices.Equal(pk.namespaces, want) {
		t.Fatalf("ceremony namespaces = %v, want %v", pk.namespaces, want)
	}
	// What is offered is decided for the portal as well.
	if _, err := env.engine.FederatedMFAMethods(ctx, 1); err != nil {
		t.Fatal(err)
	}
	env.engine.FederatedLinkPasskeyOffered(ctx)
	if len(pk.asked) < 3 || slices.ContainsFunc(pk.asked, func(ns string) bool { return ns != session.NamespacePortal }) {
		t.Fatalf("availability asked for %v, want the portal only", pk.asked)
	}
}

// A refused federated assertion counts per IP as well as per user: one host
// walking many accounts trips the limiter, and an account attacked from many
// hosts does too.
func TestFederatedPasskeyFailuresCountPerUserAndPerIP(t *testing.T) {
	ctx := context.Background()
	verify := func(env *portalStepUpEnv, user int64, ip string) error {
		return env.engine.VerifyPasskeyFederated(ctx, PasskeyPurposeFederatedMFA, "tok", user, ip, "c", []byte(`{}`))
	}
	for name, vary := range map[string]func(i int) (int64, string){
		"one IP, many users": func(i int) (int64, string) { return int64(100 + i), "192.0.2.1" },
		"one user, many IPs": func(i int) (int64, string) { return 7, "198.51.100." + strconv.Itoa(i+1) },
	} {
		env := newPasskeyEnv(t, false, &stubPasskeys{has: true, available: true, finishErr: errStubRefused})
		for i := range mfaFailThreshold {
			user, ip := vary(i)
			if err := verify(env, user, ip); !errors.Is(err, ErrMFAVerifyFailed) {
				t.Fatalf("%s: attempt %d: %v", name, i, err)
			}
		}
		user, ip := vary(mfaFailThreshold)
		if err := verify(env, user, ip); !errors.Is(err, ErrMFARateLimited) {
			t.Fatalf("%s: not limited after %d failures: %v", name, mfaFailThreshold, err)
		}
	}
}
