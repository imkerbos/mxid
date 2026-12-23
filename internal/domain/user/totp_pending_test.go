package user

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"

	"github.com/imkerbos/mxid/pkg/crypto"
	"github.com/imkerbos/mxid/pkg/event"
	"github.com/imkerbos/mxid/pkg/snowflake"
)

// newPendingEnv is the real service over a real (sqlite) repository, with user
// 1 and no factor. held is what the passkey domain would answer.
func newPendingEnv(t *testing.T, held bool) (*Service, *gorm.DB) {
	t.Helper()
	repo, db := newPwdMFARepo(t)
	seedUser(t, db)
	// The unique key the setup race relies on; the tags do not carry it.
	if err := db.Exec("CREATE UNIQUE INDEX uk_user_mfa ON mxid_user_mfa (user_id, type)").Error; err != nil {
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
	rdb := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	s := &Service{repo: repo, backupRepo: NewBackupCodeRepository(db), masterKey: mk, issuer: "MXID", idGen: ids, eventBus: event.NewBus(nil)}
	s.SetTOTPReplayGuard(rdb)
	s.SetPasskeyLookups(func(context.Context, int64) (bool, error) { return held, nil }, nil)
	return s, db
}

func setup(t *testing.T, s *Service, sid string) string {
	t.Helper()
	secret, url, err := s.SetupTOTP(context.Background(), 1, sid)
	if err != nil || secret == "" || url == "" {
		t.Fatalf("setup(%s): %q %q %v", sid, secret, url, err)
	}
	return secret
}

func codeFor(t *testing.T, secret string) string {
	t.Helper()
	c, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func totpRow(t *testing.T, s *Service) *UserMFA {
	t.Helper()
	m, err := s.repo.GetMFA(context.Background(), 1, MFATypeTotp)
	if err != nil {
		t.Fatalf("totp row: %v", err)
	}
	return m
}

func seedCodes(t *testing.T, db *gorm.DB) {
	t.Helper()
	for i := range 3 {
		if err := db.Create(&MFABackupCode{ID: int64(500 + i), UserID: 1, CodeHash: "h", CreatedAt: time.Now()}).Error; err != nil {
			t.Fatal(err)
		}
	}
}

// Only its own activation accepts a pending secret. The check behind login,
// step-up and the federated steps refuses it and leaves the row unverified.
func TestVerifyTOTPRefusesAPendingSecret(t *testing.T) {
	ctx := context.Background()
	s, _ := newPendingEnv(t, false)
	secret := setup(t, s, "sid-a")

	if err := s.VerifyTOTP(ctx, 1, codeFor(t, secret)); !errors.Is(err, ErrMFANotEnrolled) {
		t.Fatalf("pending secret on VerifyTOTP: %v", err)
	}
	if totpRow(t, s).Verified {
		t.Fatal("VerifyTOTP activated a pending row")
	}
	// The refusal did not spend the code either: enrolment still works.
	if err := s.ActivateTOTP(ctx, 1, "sid-a", codeFor(t, secret)); err != nil {
		t.Fatalf("activate: %v", err)
	}
	row := totpRow(t, s)
	if !row.Verified || !row.IsDefault || *row.Config != "{}" {
		t.Fatalf("activated row = %+v (config %s)", row, *row.Config)
	}
	if _, _, err := s.SetupTOTP(ctx, 1, "sid-a"); !errors.Is(err, ErrMFAAlreadyExists) {
		t.Fatalf("setup over an active factor: %v", err)
	}
}

// A pending secret belongs to the session that created it. Another session's
// setup gets a new one, after which the first can never be activated.
func TestPendingSecretIsBoundToItsSession(t *testing.T) {
	ctx := context.Background()
	s, _ := newPendingEnv(t, false)
	planted := setup(t, s, "attacker")
	if again := setup(t, s, "attacker"); again != planted {
		t.Fatal("repeated setup on one session changed the secret the QR shows")
	}
	if err := s.ActivateTOTP(ctx, 1, "owner", codeFor(t, planted)); !errors.Is(err, ErrMFANotEnrolled) {
		t.Fatalf("activation from another session: %v", err)
	}
	owner := setup(t, s, "owner")
	if owner == planted {
		t.Fatal("the owner was handed the secret another session created")
	}
	for _, sid := range []string{"attacker", "owner", ""} {
		if err := s.ActivateTOTP(ctx, 1, sid, codeFor(t, planted)); err == nil {
			t.Fatalf("planted secret activated from %q", sid)
		}
	}
	if err := s.ActivateTOTP(ctx, 1, "owner", codeFor(t, owner)); err != nil {
		t.Fatalf("owner's enrolment: %v", err)
	}
	if _, _, err := s.SetupTOTP(ctx, 1, ""); err == nil {
		t.Fatal("setup without a session")
	}
}

// Past its lifetime, or written before the lifetime existed, a pending secret
// is dead even for the session that made it, and setup replaces it.
func TestExpiredPendingSecretCannotBeActivated(t *testing.T) {
	expired, _ := json.Marshal(pendingTOTP{Session: hashPendingSession("sid-a"), ExpiresAt: time.Now().Add(-time.Second).Unix()})
	for name, config := range map[string]string{"expired": string(expired), "no metadata": "{}"} {
		t.Run(name, func(t *testing.T) {
			s, db := newPendingEnv(t, false)
			secret := setup(t, s, "sid-a")
			if err := db.Model(&UserMFA{}).Where("user_id = ?", 1).Update("config", config).Error; err != nil {
				t.Fatal(err)
			}
			if err := s.ActivateTOTP(context.Background(), 1, "sid-a", codeFor(t, secret)); !errors.Is(err, ErrMFANotEnrolled) {
				t.Fatalf("activate: %v", err)
			}
			if totpRow(t, s).Verified {
				t.Fatal("dead pending row was activated")
			}
			if setup(t, s, "sid-a") == secret {
				t.Fatal("setup reused the dead secret")
			}
		})
	}
	s, _ := newPendingEnv(t, false)
	setup(t, s, "sid-a")
	var p pendingTOTP
	if err := json.Unmarshal([]byte(*totpRow(t, s).Config), &p); err != nil {
		t.Fatal(err)
	}
	if left := time.Until(time.Unix(p.ExpiresAt, 0)); left <= 0 || left > 10*time.Minute {
		t.Fatalf("pending lifetime %v, want at most ten minutes", left)
	}
}

// The first factor voids backup codes minted before it; an additional one
// leaves the codes of the factor already held.
func TestFirstFactorVoidsOlderBackupCodes(t *testing.T) {
	ctx := context.Background()
	for _, held := range []bool{false, true} {
		want := int64(0)
		if held {
			want = 3
		}
		s, db := newPendingEnv(t, held)
		seedCodes(t, db)
		if err := s.ActivateTOTP(ctx, 1, "sid", codeFor(t, setup(t, s, "sid"))); err != nil {
			t.Fatal(err)
		}
		if n := countCodes(t, s, 1); n != want {
			t.Errorf("TOTP, passkey held=%v: %d codes left, want %d", held, n, want)
		}
		// Codes issued once the factor exists are ordinary codes.
		if codes, err := s.GenerateBackupCodes(ctx, 1); err != nil || s.ConsumeBackupCode(ctx, 1, codes[0]) != nil {
			t.Errorf("codes issued after enrolment do not work: %v", err)
		}

		s, db = newPendingEnv(t, held)
		seedCodes(t, db)
		if err := s.PrepareFactorEnrolment(ctx, 1); err != nil {
			t.Fatal(err)
		}
		if n := countCodes(t, s, 1); n != want {
			t.Errorf("passkey, passkey held=%v: %d codes left, want %d", held, n, want)
		}
	}
	// TOTP active: a first passkey is not the first factor.
	s, db := newPendingEnv(t, false)
	if err := s.ActivateTOTP(ctx, 1, "sid", codeFor(t, setup(t, s, "sid"))); err != nil {
		t.Fatal(err)
	}
	seedCodes(t, db)
	if err := s.PrepareFactorEnrolment(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if n := countCodes(t, s, 1); n != 3 || !totpRow(t, s).Verified {
		t.Fatalf("enrolling a passkey beside TOTP: %d codes, verified %v", n, totpRow(t, s).Verified)
	}
}

// Enrolling another factor removes the pending row, whoever started it. A
// failed lookup refuses, so the caller does not store its factor.
func TestPrepareFactorEnrolmentDropsThePendingRow(t *testing.T) {
	ctx := context.Background()
	s, _ := newPendingEnv(t, false)
	secret := setup(t, s, "sid-a")
	if err := s.PrepareFactorEnrolment(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.repo.GetMFA(ctx, 1, MFATypeTotp); err == nil {
		t.Fatal("pending row survived")
	}
	if err := s.ActivateTOTP(ctx, 1, "sid-a", codeFor(t, secret)); !errors.Is(err, ErrMFANotEnrolled) {
		t.Fatalf("activate after removal: %v", err)
	}
	s.SetPasskeyLookups(func(context.Context, int64) (bool, error) { return false, errors.New("db down") }, nil)
	if err := s.PrepareFactorEnrolment(ctx, 1); err == nil {
		t.Fatal("failed factor lookup read as an answer")
	}
	if err := s.ActivateTOTP(ctx, 1, "sid-a", codeFor(t, setup(t, s, "sid-a"))); err == nil || totpRow(t, s).Verified {
		t.Fatalf("activated on a failed factor lookup: %v", err)
	}
}

// The bookkeeping stays inside: the MFA list shows no pending metadata.
func TestListMFAHidesPendingMetadata(t *testing.T) {
	s, _ := newPendingEnv(t, false)
	setup(t, s, "sid-a")
	rows, err := s.ListMFA(context.Background(), 1)
	if err != nil || len(rows) != 1 || rows[0].Config != nil {
		t.Fatalf("list = %+v %v", rows, err)
	}
}
