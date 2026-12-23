package passkey

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/internal/domain/user"
	"github.com/imkerbos/mxid/pkg/crypto"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/event"
	"github.com/imkerbos/mxid/pkg/snowflake"
	"github.com/imkerbos/mxid/pkg/tenantscope"
)

const plantedPassword = "Sup3rSecret!"

// realFactors puts the real user service behind the federated environment's
// engine, with userA as a password account.
func realFactors(t *testing.T, env *fedEnv) *user.Service {
	t.Helper()
	sys := env.db.WithContext(tenantscope.SystemContext())
	if err := sys.AutoMigrate(&user.User{}, &user.UserMFA{}, &user.MFABackupCode{}); err != nil {
		t.Fatal(err)
	}
	// The migration's unique key: the pending-row insert conflicts on it.
	if err := sys.Exec("CREATE UNIQUE INDEX uk_user_mfa ON mxid_user_mfa (user_id, type)").Error; err != nil {
		t.Fatal(err)
	}
	hash, err := crypto.HashPassword(plantedPassword)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := sys.Create(&user.User{ID: userA, TenantID: testTenant, Username: "alice", PasswordHash: hash, Status: 1, CreatedAt: now, UpdatedAt: now}).Error; err != nil {
		t.Fatal(err)
	}
	mk, err := crypto.NewMasterKey(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	ids, err := snowflake.New(1)
	if err != nil {
		t.Fatal(err)
	}
	repo := user.NewGormRepository(env.db)
	users := user.NewService(repo, ids, event.NewBus(nil), nil, mk, "")
	users.SetTOTPReplayGuard(env.rdb)
	users.SetBackupCodeRepository(user.NewBackupCodeRepository(env.db))
	users.SetPasskeyLookups(env.svc.Has, nil)
	env.eng.SetMFAVerifier(users)
	env.eng.RegisterProvider(authn.NewLocalProvider(authn.BuildAuthQuerierWithEmail(
		func(ctx context.Context, tid int64, name string) (*authn.UserAuth, error) {
			u, err := repo.GetByUsername(ctx, tid, name)
			if err != nil {
				return nil, err
			}
			return &authn.UserAuth{ID: u.ID, Username: u.Username, PasswordHash: u.PasswordHash, Status: int(u.Status)}, nil
		},
		func(context.Context, int64, string) (*authn.UserAuth, error) { return nil, errors.New("unused") },
	)))
	return users
}

// A session sets TOTP up and keeps the secret without ever verifying it; the
// owner then registers a passkey. The planted code must open nothing on the
// account: not a step-up, not a login, not a parked federated step. Checked
// with the row removed by the registration, and again with a row that is still
// there, so neither defence rests on the other.
func TestPlantedTOTPSecretOpensNothing(t *testing.T) {
	for _, tc := range []struct {
		name    string
		survive bool
	}{{"row dropped by the registration", false}, {"row still pending", true}} {
		t.Run(tc.name, func(t *testing.T) {
			env := newFedEnv(t, true)
			users := realFactors(t, env)
			env.svc.beforeRegister = users.PrepareFactorEnrolment
			if tc.survive {
				env.svc.beforeRegister = nil
			}
			secret, _, err := users.SetupTOTP(env.ctx, userA, "attacker")
			if err != nil {
				t.Fatal(err)
			}
			key, _ := env.register(userA, bindA)
			planted := func() string {
				c, err := totp.GenerateCode(secret, time.Now())
				if err != nil {
					t.Fatal(err)
				}
				return c
			}
			wantRow := func(after string) {
				t.Helper()
				rows, err := users.ListMFA(env.ctx, userA)
				if err != nil {
					t.Fatal(err)
				}
				if tc.survive != (len(rows) == 1) || (len(rows) == 1 && rows[0].Verified) {
					t.Fatalf("after %s: rows = %+v", after, rows)
				}
			}
			wantRow("registration")

			if err := env.eng.VerifyStepUp(env.ctx, userA, "192.0.2.1", planted()); err == nil {
				t.Fatal("the planted code passed step-up")
			}
			wantRow("step-up")

			res, err := env.eng.Login(env.ctx, &authn.AuthRequest{
				TenantID: testTenant, AuthType: authn.LocalProviderType, ClientIP: "192.0.2.1",
				Credentials: map[string]string{"username": "alice", "password": plantedPassword},
			}, nsPortal)
			if err != nil || !res.MFARequired || len(res.MFAMethods) != 1 || res.MFAMethods[0] != "webauthn" {
				t.Fatalf("login = %+v %v, want a passkey challenge", res, err)
			}
			if _, err := env.eng.VerifyMFAChallenge(env.ctx, res.Challenge, planted()); !errors.Is(err, authn.ErrMFAVerifyFailed) {
				t.Fatalf("the planted code at login: %v", err)
			}
			wantRow("login")

			mfa, link := env.parkMFA(userA), env.parkLink(userA)
			wantRefusal(t, "federated MFA", env.code("mfa", mfa, planted()), http.StatusBadRequest, errcode.NumInvalidMFACode)
			wantRefusal(t, "federated link", env.code("link", link, planted()), http.StatusBadRequest, errcode.NumInvalidMFACode)
			wantRow("the federated steps")
			if len(env.sessions(userA)) != 0 || len(env.binds) != 0 {
				t.Fatal("the planted code produced a session or a binding")
			}

			// The owner's passkey is unaffected.
			key.count = 1
			b := env.begin("mfa", mfa)
			if w := env.finish("mfa", mfa, b.Ceremony, key.get(b.Options)); w.Code != http.StatusOK {
				t.Fatalf("owner's passkey: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

// A registration whose hook fails stores nothing: a factor must not appear
// while the state it invalidates is still there.
func TestBeforeRegisterErrorStoresNothing(t *testing.T) {
	f := newFixture(t)
	f.svc.beforeRegister = func(context.Context, int64) error { return errors.New("db down") }
	key := newVAuthenticator(t, testRPID, testPortalOrigin)
	b, err := f.svc.BeginRegistration(f.ctx, nsPortal, userA, bindA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.FinishRegistration(f.ctx, nsPortal, userA, bindA, b.Ceremony, "", json.RawMessage(key.create(b.Options))); err == nil {
		t.Fatal("registered although the hook failed")
	}
	if n, err := f.repo.CountByUser(f.ctx, userA); err != nil || n != 0 {
		t.Fatalf("%d passkeys stored, %v", n, err)
	}
}
