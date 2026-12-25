package authn

import (
	"context"
	"errors"
	"testing"

	"github.com/imkerbos/mxid/pkg/session"
)

// A backup code stands in for a factor the account holds. On one that holds
// none, or whose factors cannot be read, it is a wrong code and is not spent.
func TestBackupCodeNeedsAFactor(t *testing.T) {
	ctx := context.Background()
	const code = "abcd-efgh"
	for entry, submit := range map[string]func(*portalStepUpEnv) error{
		"step-up": func(e *portalStepUpEnv) error { return e.engine.VerifyStepUp(ctx, 1, "ip", code) },
		"login challenge": func(e *portalStepUpEnv) error {
			tok, err := e.engine.issueMFAChallenge(ctx, &mfaChallengePayload{
				UserID: 1, TenantID: 1, Username: "alice", AuthType: LocalProviderType, Namespace: session.NamespacePortal,
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = e.engine.VerifyMFAChallenge(ctx, tok, code)
			return err
		},
	} {
		for _, tc := range []struct {
			name      string
			totp      bool
			pk        *stubPasskeys
			lookupErr error
			ok        bool
		}{
			{"no factor", false, &stubPasskeys{}, nil, false},
			{"no factor, no passkey domain", false, nil, nil, false},
			{"TOTP", true, &stubPasskeys{}, nil, true},
			{"passkey", false, &stubPasskeys{has: true}, nil, true},
			{"TOTP lookup fails", true, &stubPasskeys{}, errors.New("db down"), false},
			{"passkey lookup fails", false, &stubPasskeys{hasErr: errors.New("db down")}, nil, false},
		} {
			env := newPasskeyEnv(t, tc.totp, tc.pk)
			env.mfa.backup, env.mfa.factorErr = code, tc.lookupErr
			err := submit(env)
			if tc.ok {
				if err != nil || env.mfa.backupsUsed != 1 {
					t.Errorf("%s, %s: %v, %d spent", entry, tc.name, err, env.mfa.backupsUsed)
				}
				continue
			}
			if !errors.Is(err, ErrMFAVerifyFailed) || env.mfa.backupsUsed != 0 {
				t.Errorf("%s, %s: %v, %d spent; want the wrong-code answer and none", entry, tc.name, err, env.mfa.backupsUsed)
			}
		}
	}
}
