package user

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/imkerbos/mxid/pkg/dberr"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// TOTP errors.
var (
	ErrMasterKeyMissing = errors.New("master key not configured")
	ErrMFAAlreadyExists = errors.New("totp already enrolled")
	ErrMFANotEnrolled   = errors.New("totp not enrolled")
	ErrMFAInvalidCode   = errors.New("invalid totp code")
	// ErrMFAFactorNotFound — the factor to delete does not exist. Not
	// ErrMFANotEnrolled: the route takes any factor type, not only totp.
	ErrMFAFactorNotFound = errors.New("mfa factor not found")
	// ErrMFACodeReused is a cryptographically-valid code whose time-step was
	// already consumed (single-use replay). Distinct from ErrMFAInvalidCode so
	// authenticated callers (enroll/re-verify) can tell the user to wait for the
	// next code. Login/step-up deliberately collapse it back to a generic failure
	// to avoid confirming to an attacker that a captured code was ever valid.
	ErrMFACodeReused = errors.New("totp code already used")
)

// pendingTOTPTTL bounds how long an unverified secret can be activated: long
// enough to install an authenticator and scan, short enough that a secret
// planted by a stolen session is dead before the owner comes back.
const pendingTOTPTTL = 10 * time.Minute

// pendingTOTP is what an unverified TOTP row keeps in its config column: the
// session that created the secret (hashed, the raw id is a live credential) and
// when it stops being usable. Cleared on activation.
type pendingTOTP struct {
	Session   string `json:"pending_session"`
	ExpiresAt int64  `json:"pending_expires_at"` // unix seconds
}

func hashPendingSession(sessionID string) string {
	sum := sha256.Sum256([]byte(sessionID))
	return hex.EncodeToString(sum[:])
}

// pendingUsableBy reports whether an unverified row belongs to sessionID and is
// still inside its lifetime. A row without the metadata (written before it
// existed) or with an unreadable one belongs to nobody.
func pendingUsableBy(mfa *UserMFA, sessionID string, now time.Time) bool {
	if mfa == nil || mfa.Verified || sessionID == "" || mfa.Config == nil || mfa.Secret == nil || *mfa.Secret == "" {
		return false
	}
	var p pendingTOTP
	if err := json.Unmarshal([]byte(*mfa.Config), &p); err != nil || p.Session == "" {
		return false
	}
	want := hashPendingSession(sessionID)
	return subtle.ConstantTimeCompare([]byte(p.Session), []byte(want)) == 1 && now.Unix() < p.ExpiresAt
}

// SetupTOTP starts TOTP enrollment for a user on one session.
//
// Generates a fresh RFC 6238 secret (SHA1, 6 digits, 30s step — the algorithm
// every authenticator app supports), encrypts it with the master key, and
// persists an unverified mxid_user_mfa row. Returns the base32 secret for
// manual entry and an otpauth:// URL the caller renders as a QR code.
//
// The pending secret belongs to sessionID and lives for pendingTOTPTTL. The
// same session asking again gets the same secret; any other session, or the
// same one after expiry, gets a new secret and the old one is gone, so a secret
// shown to one session can never be activated by the owner from another.
//
// A verified row returns ErrMFAAlreadyExists — disable it first to re-enroll.
func (s *Service) SetupTOTP(ctx context.Context, userID int64, sessionID string) (secret, otpauthURL string, err error) {
	if s.masterKey == nil {
		return "", "", ErrMasterKeyMissing
	}
	if sessionID == "" {
		return "", "", errors.New("totp setup needs a session")
	}

	u, err := s.repo.GetByID(ctx, userID)
	if err != nil {
		if dberr.IsNotFound(err) {
			return "", "", ErrUserNotFound
		}
		return "", "", fmt.Errorf("get user: %w", err)
	}

	// Each pass either finishes or lost a race to another setup, whose row the
	// next pass reads. Three is more than a double-click needs.
	for range 3 {
		existing, err := s.repo.GetMFA(ctx, userID, MFATypeTotp)
		if err != nil && !dberr.IsNotFound(err) {
			return "", "", fmt.Errorf("get mfa: %w", err)
		}
		if err == nil && existing != nil {
			if existing.Verified {
				return "", "", ErrMFAAlreadyExists
			}
			// REUSE this session's own secret. Enrollment fires setup more than
			// once (a double-click, React StrictMode double-effect), and a fresh
			// secret each time would not match the QR the user scanned.
			if pendingUsableBy(existing, sessionID, time.Now()) {
				return s.reuseTOTP(existing, u.Username)
			}
			// By id, so a concurrent setup's newer row is never the one removed.
			if err := s.repo.DeletePendingMFAByID(ctx, existing.ID); err != nil {
				return "", "", fmt.Errorf("drop stale enrollment: %w", err)
			}
		}

		secret, otpauthURL, inserted, err := s.createPendingTOTP(ctx, userID, sessionID, u.Username)
		if err != nil {
			return "", "", err
		}
		if inserted {
			return secret, otpauthURL, nil
		}
	}
	return "", "", errors.New("totp enrollment contended, retry")
}

// createPendingTOTP stores a new unverified secret bound to sessionID.
// inserted is false when another setup's row got there first.
func (s *Service) createPendingTOTP(ctx context.Context, userID int64, sessionID, account string) (secret, otpauthURL string, inserted bool, err error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      s.issuer,
		AccountName: account,
		Period:      30,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1,
	})
	if err != nil {
		return "", "", false, fmt.Errorf("generate totp key: %w", err)
	}
	encSecret, err := s.masterKey.Encrypt([]byte(key.Secret()))
	if err != nil {
		return "", "", false, fmt.Errorf("encrypt secret: %w", err)
	}
	now := time.Now()
	raw, err := json.Marshal(pendingTOTP{Session: hashPendingSession(sessionID), ExpiresAt: now.Add(pendingTOTPTTL).Unix()})
	if err != nil {
		return "", "", false, fmt.Errorf("encode enrollment: %w", err)
	}
	config := string(raw)
	inserted, err = s.repo.CreateMFA(ctx, &UserMFA{
		ID:        s.idGen.Generate(),
		UserID:    userID,
		Type:      MFATypeTotp,
		Secret:    &encSecret,
		Config:    &config,
		Verified:  false,
		CreatedAt: now,
		UpdatedAt: now,
	})
	if err != nil {
		return "", "", false, fmt.Errorf("create mfa: %w", err)
	}
	return key.Secret(), key.URL(), inserted, nil
}

// reuseTOTP returns the (base32 secret, otpauth URL) for an existing unverified
// enrollment so repeated SetupTOTP calls are idempotent. The URL is rebuilt from
// the stored secret to exactly match what totp.Generate would have produced.
func (s *Service) reuseTOTP(mfa *UserMFA, account string) (string, string, error) {
	if mfa.Secret == nil || *mfa.Secret == "" {
		return "", "", ErrMFANotEnrolled
	}
	plain, err := s.masterKey.Decrypt(*mfa.Secret)
	if err != nil {
		return "", "", fmt.Errorf("decrypt secret: %w", err)
	}
	b32 := string(plain)
	v := url.Values{}
	v.Set("secret", b32)
	v.Set("issuer", s.issuer)
	v.Set("algorithm", "SHA1")
	v.Set("digits", "6")
	v.Set("period", "30")
	u := url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + s.issuer + ":" + account, RawQuery: v.Encode()}
	return b32, u.String(), nil
}

// VerifyTOTP checks a code against the user's ACTIVE TOTP factor. This is the
// check behind login MFA, step-up, federated MFA and identity linking, so an
// unverified row answers ErrMFANotEnrolled exactly like no row: whoever started
// that enrollment has proved nothing, and a planted secret must never pass.
//
// Uses a ±1 step window (default in pquerna/otp) to tolerate small clock skew.
// Returns ErrMFAInvalidCode on mismatch — never reveal the secret or which
// row was queried.
func (s *Service) VerifyTOTP(ctx context.Context, userID int64, code string) error {
	if s.masterKey == nil {
		return ErrMasterKeyMissing
	}
	mfa, err := s.getTOTP(ctx, userID)
	if err != nil {
		return err
	}
	if !mfa.Verified {
		return ErrMFANotEnrolled
	}
	return s.checkTOTPCode(ctx, mfa, code)
}

// ActivateTOTP finishes the enrollment sessionID started: a correct code turns
// the pending row into the active factor. It is the only way a pending row is
// ever used, and only for the session that created it, inside its lifetime;
// otherwise ErrMFANotEnrolled.
//
// When TOTP is the account's first factor its backup codes go in the same
// transaction: codes minted before the account had a factor were never backed
// by one and must not become valid now.
func (s *Service) ActivateTOTP(ctx context.Context, userID int64, sessionID, code string) error {
	if s.masterKey == nil {
		return ErrMasterKeyMissing
	}
	mfa, err := s.getTOTP(ctx, userID)
	if err != nil {
		return err
	}
	if !pendingUsableBy(mfa, sessionID, time.Now()) {
		return ErrMFANotEnrolled
	}
	if err := s.checkTOTPCode(ctx, mfa, code); err != nil {
		return err
	}
	firstFactor := true
	if s.passkeyHeld != nil {
		held, err := s.passkeyHeld(ctx, userID)
		if err != nil {
			return fmt.Errorf("check other factors: %w", err)
		}
		firstFactor = !held
	}
	ok, err := s.repo.ActivatePendingMFATx(ctx, mfa, firstFactor)
	if err != nil {
		return fmt.Errorf("activate mfa: %w", err)
	}
	if !ok {
		// Replaced or removed while the code was being checked.
		return ErrMFANotEnrolled
	}
	return nil
}

// PrepareFactorEnrolment runs before another domain (passkeys) stores a new
// factor. It drops a pending TOTP enrollment, which the new factor makes moot,
// and, when the account holds no factor yet, any backup codes that were minted
// before one existed. An error must refuse the enrolment.
func (s *Service) PrepareFactorEnrolment(ctx context.Context, userID int64) error {
	hasTOTP := false
	mfa, err := s.getTOTP(ctx, userID)
	switch {
	case errors.Is(err, ErrMFANotEnrolled):
	case err != nil:
		return err
	case mfa.Verified:
		hasTOTP = true
	default:
		if err := s.repo.DeletePendingMFAByID(ctx, mfa.ID); err != nil {
			return fmt.Errorf("drop pending enrollment: %w", err)
		}
	}
	if hasTOTP {
		return nil
	}
	if s.passkeyHeld != nil {
		held, err := s.passkeyHeld(ctx, userID)
		if err != nil {
			return fmt.Errorf("check other factors: %w", err)
		}
		if held {
			return nil
		}
	}
	return s.DeleteBackupCodes(ctx, userID)
}

// getTOTP loads the user's TOTP row, active or pending. ErrMFANotEnrolled when
// there is none or it carries no secret.
func (s *Service) getTOTP(ctx context.Context, userID int64) (*UserMFA, error) {
	mfa, err := s.repo.GetMFA(ctx, userID, MFATypeTotp)
	if err != nil {
		if dberr.IsNotFound(err) {
			return nil, ErrMFANotEnrolled
		}
		return nil, fmt.Errorf("get mfa: %w", err)
	}
	if mfa == nil || mfa.Secret == nil || *mfa.Secret == "" {
		return nil, ErrMFANotEnrolled
	}
	return mfa, nil
}

// checkTOTPCode validates code against mfa's secret and spends its time-step.
func (s *Service) checkTOTPCode(ctx context.Context, mfa *UserMFA, code string) error {
	plain, err := s.masterKey.Decrypt(*mfa.Secret)
	if err != nil {
		return fmt.Errorf("decrypt secret: %w", err)
	}

	// Validate-then-claim for single-use (replay) protection. We can't use
	// the bare totp.Validate because it never tells us WHICH step matched —
	// and we need the matched step to reject a previously-consumed code.
	// Walk the same ±skew window pquerna/otp uses, find the exact step that
	// validates, then atomically claim it (reject if already consumed).
	matchedStep, ok := s.matchTOTPStep(code, string(plain))
	if !ok {
		return ErrMFAInvalidCode
	}
	claimed, claimErr := s.claimTOTPStep(ctx, mfa.UserID, matchedStep)
	if claimErr != nil {
		// Replay store is down — fail CLOSED, but this is not a replay, so return
		// the generic invalid-code (not the "already used, wait" hint).
		return ErrMFAInvalidCode
	}
	if !claimed {
		// Code is cryptographically valid but its time-step was already
		// consumed in this window — a replay. Return a distinct error so
		// authenticated callers can hint "wait for the next code"; login/step-up
		// collapse it back to the opaque failure (see VerifyMFAChallenge /
		// VerifyStepUp) so no attacker learns a captured code was valid.
		return ErrMFACodeReused
	}
	return nil
}

// HasVerifiedTOTP reports whether the user has an active TOTP factor. Used by
// the auth engine to decide if a login attempt needs an MFA challenge step.
func (s *Service) HasVerifiedTOTP(ctx context.Context, userID int64) (bool, error) {
	mfa, err := s.repo.GetMFA(ctx, userID, MFATypeTotp)
	if err != nil {
		if dberr.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("get mfa: %w", err)
	}
	return mfa.Verified, nil
}
