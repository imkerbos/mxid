package passkey

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
)

const (
	// MaxPerUser caps how many passkeys one account may hold. Ten covers a
	// phone, a laptop, a couple of security keys and their spares; past that
	// the allow-list sent to every login only grows.
	MaxPerUser = 10
	// MaxNameLen is the display-name cap, in characters (the column is
	// VARCHAR(64), which PostgreSQL counts in characters).
	MaxNameLen = 64
	// userHandleBytes is the WebAuthn user.id length. 32 random bytes: opaque,
	// unlinkable to the username, well inside the 64-byte spec limit.
	userHandleBytes = 32
	maxTransports   = 8
)

// knownTransports are the only transport hints stored. The client reports
// them, so anything else is dropped rather than persisted.
var knownTransports = map[string]struct{}{
	string(protocol.USB): {}, string(protocol.NFC): {}, string(protocol.BLE): {},
	string(protocol.SmartCard): {}, string(protocol.Hybrid): {}, string(protocol.Internal): {},
}

// UserLookup returns the account name and display name an authenticator shows
// next to the credential.
type UserLookup func(ctx context.Context, userID int64) (username, displayName string, err error)

// Deps wires a Service.
type Deps struct {
	Repo  Repository
	Redis *redis.Client
	IDGen func() int64
	RP    RPSource
	User  UserLookup
	// BeforeRegister runs once a registration verified and before it is stored;
	// its error refuses the registration. The app wires it to drop state the
	// new factor invalidates (a pending TOTP enrollment, backup codes older
	// than any factor). nil = nothing.
	BeforeRegister func(ctx context.Context, userID int64) error
	// AfterLastRemoved runs when a user's last passkey is deleted (self or
	// admin). The app wires it to the same backup-code cleanup TOTP removal
	// performs, when no other factor remains. nil = nothing.
	AfterLastRemoved func(ctx context.Context, userID int64) error
	Logger           *zap.Logger
	Now              func() time.Time
}

// Service runs passkey ceremonies and manages stored credentials.
type Service struct {
	repo             Repository
	ceremonies       ceremonyStore
	idGen            func() int64
	rp               RPSource
	user             UserLookup
	beforeRegister   func(ctx context.Context, userID int64) error
	afterLastRemoved func(ctx context.Context, userID int64) error
	logger           *zap.Logger
	now              func() time.Time
}

// NewService builds a Service.
func NewService(d Deps) *Service {
	logger := d.Logger
	if logger == nil {
		logger = zap.NewNop()
	}
	now := d.Now
	if now == nil {
		now = time.Now
	}
	return &Service{
		repo:             d.Repo,
		ceremonies:       ceremonyStore{rdb: d.Redis},
		idGen:            d.IDGen,
		rp:               d.RP,
		user:             d.User,
		beforeRegister:   d.BeforeRegister,
		afterLastRemoved: d.AfterLastRemoved,
		logger:           logger,
		now:              now,
	}
}

// Begin is what a begin endpoint returns: the ceremony token the finish call
// must echo, and the options object for navigator.credentials.create/get.
type Begin struct {
	Ceremony string `json:"ceremony"`
	Options  any    `json:"options"`
}

// Available reports whether a relying party resolves for the namespace.
func (s *Service) Available(ctx context.Context, namespace string) bool {
	_, err := s.rp.Resolve(ctx, namespace)
	return err == nil
}

// Has reports whether the user holds at least one passkey.
func (s *Service) Has(ctx context.Context, userID int64) (bool, error) {
	n, err := s.repo.CountByUser(ctx, userID)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// UsersWithPasskeys reports which of userIDs hold at least one passkey, in
// one query. Callers pass a bounded list (one page of users).
func (s *Service) UsersWithPasskeys(ctx context.Context, userIDs []int64) (map[int64]bool, error) {
	return s.repo.UsersWithPasskeys(ctx, userIDs)
}

// List returns the user's passkeys as response DTOs.
func (s *Service) List(ctx context.Context, userID int64) ([]View, error) {
	rows, err := s.repo.ListByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]View, 0, len(rows))
	for _, p := range rows {
		out = append(out, toView(p))
	}
	return out, nil
}

func (s *Service) webAuthn(rp RP) (*webauthn.WebAuthn, error) {
	timeout := webauthn.TimeoutConfig{Enforce: true, Timeout: CeremonyTTL, TimeoutUVD: CeremonyTTL}
	return webauthn.New(&webauthn.Config{
		RPID:                  rp.ID,
		RPDisplayName:         rpDisplayName,
		RPOrigins:             rp.Origins,
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationPreferred,
		},
		Timeouts: webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
	})
}

// BeginRegistration starts adding a passkey for userID. binding ties the
// ceremony to the caller's session; the finish call must present the same.
func (s *Service) BeginRegistration(ctx context.Context, namespace string, userID int64, binding string) (*Begin, error) {
	rp, err := s.rp.Resolve(ctx, namespace)
	if err != nil {
		return nil, err
	}
	existing, err := s.repo.ListByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	if len(existing) >= MaxPerUser {
		return nil, ErrLimitReached
	}
	handle, err := s.handleFor(ctx, userID, existing)
	if err != nil {
		return nil, err
	}
	username, display, err := s.user(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("load user: %w", err)
	}
	wa, err := s.webAuthn(rp)
	if err != nil {
		return nil, fmt.Errorf("webauthn config: %w", err)
	}
	u := &waUser{handle: handle, name: username, display: display, creds: toCredentials(existing)}
	exclude := make([]protocol.CredentialDescriptor, 0, len(u.creds))
	for i := range u.creds {
		exclude = append(exclude, u.creds[i].Descriptor())
	}
	creation, sess, err := wa.BeginRegistration(u,
		webauthn.WithExclusions(exclude),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementPreferred),
	)
	if err != nil {
		return nil, fmt.Errorf("begin registration: %w", err)
	}
	token, err := s.ceremonies.put(ctx, &ceremonyState{
		Kind: KindRegister, Namespace: namespace, UserID: userID,
		Binding: bindingHash(binding), RPID: rp.ID, Session: *sess,
	})
	if err != nil {
		return nil, err
	}
	return &Begin{Ceremony: token, Options: creation}, nil
}

// FinishRegistration verifies the attestation and stores the credential.
func (s *Service) FinishRegistration(ctx context.Context, namespace string, userID int64, binding, token, name string, credential []byte) (*View, error) {
	// Validate the name before the ceremony is spent, so a typo costs nothing.
	name, err := normalizeName(name)
	if err != nil {
		return nil, err
	}
	st, err := s.ceremonies.take(ctx, token, KindRegister, namespace, userID, binding)
	if err != nil {
		return nil, err
	}
	rp, err := s.rp.Resolve(ctx, namespace)
	if err != nil {
		return nil, err
	}
	if rp.ID != st.RPID {
		// The RP configuration changed mid-ceremony; the credential would be
		// bound to an RP ID this server no longer serves.
		return nil, ErrCeremonyInvalid
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(credential)
	if err != nil {
		s.logger.Info("passkey registration: unparseable response", zap.Int64("user_id", userID), zap.Error(err))
		return nil, ErrVerifyFailed
	}
	wa, err := s.webAuthn(rp)
	if err != nil {
		return nil, fmt.Errorf("webauthn config: %w", err)
	}
	u := &waUser{handle: st.Session.UserID}
	cred, err := wa.CreateCredential(u, st.Session, parsed)
	if err != nil {
		s.logger.Info("passkey registration: attestation refused", zap.Int64("user_id", userID), zap.Error(err))
		return nil, ErrVerifyFailed
	}

	exists, err := s.repo.CredentialExists(ctx, cred.ID)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, ErrAlreadyRegistered
	}
	format := cred.AttestationFormat
	if format == "" {
		format = "none"
	}
	p := &Passkey{
		ID:                s.idGen(),
		UserID:            userID,
		UserHandle:        st.Session.UserID,
		CredentialID:      cred.ID,
		PublicKey:         cred.PublicKey,
		AttestationType:   truncate(cred.AttestationType, 32),
		AttestationFormat: truncate(format, 32),
		AAGUID:            cred.Authenticator.AAGUID,
		SignCount:         int64(cred.Authenticator.SignCount),
		Transports:        joinTransports(cred.Transport),
		Attachment:        truncate(string(cred.Authenticator.Attachment), 16),
		UserPresent:       cred.Flags.UserPresent,
		UserVerified:      cred.Flags.UserVerified,
		BackupEligible:    cred.Flags.BackupEligible,
		BackupState:       cred.Flags.BackupState,
		Name:              name,
		CreatedAt:         s.now(),
	}
	// Before the insert, not after: a passkey must never be live beside the
	// state it was meant to void.
	if s.beforeRegister != nil {
		if err := s.beforeRegister(ctx, userID); err != nil {
			return nil, fmt.Errorf("prepare registration: %w", err)
		}
	}
	// The cap is enforced again here, atomically with the insert: begin only
	// checked it, and concurrent finishes would each have passed that check.
	if err := s.repo.CreateCapped(ctx, p, MaxPerUser); err != nil {
		return nil, err
	}
	v := toView(p)
	return &v, nil
}

// BeginLogin starts an assertion for userID's passkeys. binding ties it to
// the MFA challenge (login) or the session (step-up).
func (s *Service) BeginLogin(ctx context.Context, namespace string, userID int64, binding string) (*Begin, error) {
	return s.beginAssertion(ctx, KindLogin, namespace, userID, binding)
}

// BeginFederated starts an assertion for a parked federated sign-in: kind is
// KindFederatedMFA (the federated login's MFA step) or KindFederatedLink
// (proving the account an external identity is being linked to).
//
// The link kind is a discoverable ceremony: the options carry no credential
// list and are built without reading the account at all, because the caller
// is unauthenticated and the account was picked by server-side matching. A
// list of credential ids here would tell whoever reached the link step which
// accounts hold passkeys, and which ones. The price is that only discoverable
// credentials (the default for platform passkeys) can answer it.
func (s *Service) BeginFederated(ctx context.Context, kind, namespace string, userID int64, binding string) (*Begin, error) {
	if kind != KindFederatedMFA && kind != KindFederatedLink {
		return nil, fmt.Errorf("unknown federated ceremony kind %q", kind)
	}
	return s.beginAssertion(ctx, kind, namespace, userID, binding)
}

func (s *Service) beginAssertion(ctx context.Context, kind, namespace string, userID int64, binding string) (*Begin, error) {
	rp, err := s.rp.Resolve(ctx, namespace)
	if err != nil {
		return nil, err
	}
	wa, err := s.webAuthn(rp)
	if err != nil {
		return nil, fmt.Errorf("webauthn config: %w", err)
	}
	var (
		assertion *protocol.CredentialAssertion
		sess      *webauthn.SessionData
	)
	if kind == KindFederatedLink {
		assertion, sess, err = wa.BeginDiscoverableLogin()
	} else {
		rows, lerr := s.repo.ListByUser(ctx, userID)
		if lerr != nil {
			return nil, lerr
		}
		if len(rows) == 0 {
			return nil, ErrNoPasskeys
		}
		u := &waUser{handle: rows[0].UserHandle, creds: toCredentials(rows)}
		assertion, sess, err = wa.BeginLogin(u)
	}
	if err != nil {
		return nil, fmt.Errorf("begin login: %w", err)
	}
	token, err := s.ceremonies.put(ctx, &ceremonyState{
		Kind: kind, Namespace: namespace, UserID: userID,
		Binding: bindingHash(binding), RPID: rp.ID, Session: *sess,
	})
	if err != nil {
		return nil, err
	}
	return &Begin{Ceremony: token, Options: assertion}, nil
}

// FinishLogin verifies an assertion against userID's stored passkeys and
// records the new counter. Every refusal that is about the response itself
// returns ErrVerifyFailed or ErrCeremonyInvalid; callers count both as a
// failed second factor.
func (s *Service) FinishLogin(ctx context.Context, namespace string, userID int64, binding, token string, credential []byte) error {
	return s.finishAssertion(ctx, KindLogin, namespace, userID, binding, token, credential)
}

// FinishFederated verifies the assertion of a BeginFederated ceremony of the
// same kind. The credential must belong to userID (the parked account): a
// discoverable answer naming any other account's user handle is refused.
func (s *Service) FinishFederated(ctx context.Context, kind, namespace string, userID int64, binding, token string, credential []byte) error {
	if kind != KindFederatedMFA && kind != KindFederatedLink {
		return fmt.Errorf("unknown federated ceremony kind %q", kind)
	}
	return s.finishAssertion(ctx, kind, namespace, userID, binding, token, credential)
}

func (s *Service) finishAssertion(ctx context.Context, kind, namespace string, userID int64, binding, token string, credential []byte) error {
	st, err := s.ceremonies.take(ctx, token, kind, namespace, userID, binding)
	if err != nil {
		return err
	}
	rp, err := s.rp.Resolve(ctx, namespace)
	if err != nil {
		return err
	}
	if rp.ID != st.RPID {
		return ErrCeremonyInvalid
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(credential)
	if err != nil {
		s.logger.Info("passkey assertion: unparseable response", zap.Int64("user_id", userID), zap.Error(err))
		return ErrVerifyFailed
	}
	// The credentials come from the database now, not from the begin call: a
	// passkey deleted in between no longer verifies.
	rows, err := s.repo.ListByUser(ctx, userID)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return ErrVerifyFailed
	}
	wa, err := s.webAuthn(rp)
	if err != nil {
		return fmt.Errorf("webauthn config: %w", err)
	}
	var cred *webauthn.Credential
	if kind == KindFederatedLink {
		// Discoverable: the session names no user, so the account comes from
		// the ceremony state (the parked candidate) and the response's user
		// handle must be that account's own.
		handle := rows[0].UserHandle
		u := &waUser{handle: handle, creds: toCredentials(rows)}
		cred, err = wa.ValidateDiscoverableLogin(func(_, userHandle []byte) (webauthn.User, error) {
			if len(handle) == 0 || !bytes.Equal(userHandle, handle) {
				return nil, errors.New("credential belongs to another account")
			}
			return u, nil
		}, st.Session, parsed)
	} else {
		u := &waUser{handle: st.Session.UserID, creds: toCredentials(rows)}
		cred, err = wa.ValidateLogin(u, st.Session, parsed)
	}
	if err != nil {
		s.logger.Info("passkey assertion refused", zap.Int64("user_id", userID), zap.Error(err))
		return ErrVerifyFailed
	}
	// The library flags a counter that did not advance but leaves the decision
	// to us. A regression means two authenticators share one key: refuse.
	if cred.Authenticator.CloneWarning {
		s.logger.Warn("passkey sign-count regression, assertion refused", zap.Int64("user_id", userID))
		return ErrVerifyFailed
	}
	var row *Passkey
	for _, r := range rows {
		if bytes.Equal(r.CredentialID, cred.ID) {
			row = r
			break
		}
	}
	if row == nil {
		return ErrVerifyFailed
	}
	ok, err := s.repo.RecordUse(ctx, userID, row.ID, cred.Authenticator.SignCount, Flags{
		UserPresent:    cred.Flags.UserPresent,
		UserVerified:   cred.Flags.UserVerified,
		BackupEligible: cred.Flags.BackupEligible,
		BackupState:    cred.Flags.BackupState,
	}, s.now())
	if err != nil {
		return err
	}
	if !ok {
		// Another assertion with the same counter landed first.
		s.logger.Warn("passkey sign-count race, assertion refused", zap.Int64("user_id", userID))
		return ErrVerifyFailed
	}
	return nil
}

// Rename changes a passkey's display name.
func (s *Service) Rename(ctx context.Context, userID, id int64, name string) (*View, error) {
	name, err := normalizeName(name)
	if err != nil {
		return nil, err
	}
	if name == "" {
		return nil, ErrNameInvalid
	}
	ok, err := s.repo.Rename(ctx, userID, id, name)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNotFound
	}
	p, err := s.repo.Get(ctx, userID, id)
	if err != nil {
		return nil, err
	}
	v := toView(p)
	return &v, nil
}

// Delete removes one of userID's passkeys and returns what was removed, for
// the audit entry.
func (s *Service) Delete(ctx context.Context, userID, id int64) (*View, error) {
	p, err := s.repo.Get(ctx, userID, id)
	if err != nil {
		return nil, err
	}
	ok, err := s.repo.Delete(ctx, userID, id)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNotFound
	}
	s.cleanUpAfterDelete(ctx, userID)
	v := toView(p)
	return &v, nil
}

const (
	cleanupAttempts = 2
	cleanupTimeout  = 5 * time.Second
)

// cleanUpAfterDelete runs afterLastRemoved if no passkey is left. It cannot
// fail the delete: the row is gone, and an error would lose the audit entry and
// tell the user their passkey is still there. It shares no transaction with the
// row (the hook writes through another domain's repository), so it retries once
// and outlives a client that hung up. What it leaves behind is backup codes on
// an account with no factor. Those codes still work: Engine.VerifyStepUp
// does not ask whether a factor is held, so one of them proves the account when
// an external identity is linked to it. They last until used, or until the next
// first factor is enrolled, which deletes them. Hence the error log.
func (s *Service) cleanUpAfterDelete(ctx context.Context, userID int64) {
	if s.afterLastRemoved == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	var err error
	for range cleanupAttempts {
		if err = s.cleanUpIfNoneLeft(ctx, userID); err == nil {
			return
		}
	}
	s.logger.Error("passkey deleted, cleanup after it failed", zap.Int64("user_id", userID), zap.Error(err))
}

func (s *Service) cleanUpIfNoneLeft(ctx context.Context, userID int64) error {
	n, err := s.repo.CountByUser(ctx, userID)
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	return s.afterLastRemoved(ctx, userID)
}

// handleFor returns the user's one WebAuthn user handle, minting and storing a
// random one on first registration. The stored row is the source of truth, so
// concurrent first registrations converge on a single handle; an existing
// credential's handle is offered as the candidate so the two never disagree.
func (s *Service) handleFor(ctx context.Context, userID int64, existing []*Passkey) ([]byte, error) {
	candidate := []byte(nil)
	if len(existing) > 0 && len(existing[0].UserHandle) > 0 {
		candidate = existing[0].UserHandle
	} else {
		candidate = make([]byte, userHandleBytes)
		if _, err := rand.Read(candidate); err != nil {
			return nil, fmt.Errorf("generate user handle: %w", err)
		}
	}
	return s.repo.EnsureHandle(ctx, userID, candidate)
}

// normalizeName trims and bounds a display name. "" is returned as-is so the
// caller can default it.
func normalizeName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) > MaxNameLen {
		return "", ErrNameInvalid
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", ErrNameInvalid
		}
	}
	return name, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func joinTransports(ts []protocol.AuthenticatorTransport) string {
	seen := make(map[string]struct{}, len(ts))
	out := make([]string, 0, len(ts))
	for _, t := range ts {
		v := string(t)
		if _, ok := knownTransports[v]; !ok {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
		if len(out) == maxTransports {
			break
		}
	}
	return strings.Join(out, ",")
}

func splitTransports(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, ",")
}

func toCredentials(rows []*Passkey) []webauthn.Credential {
	out := make([]webauthn.Credential, 0, len(rows))
	for _, p := range rows {
		var f protocol.AuthenticatorFlags
		if p.UserPresent {
			f |= protocol.FlagUserPresent
		}
		if p.UserVerified {
			f |= protocol.FlagUserVerified
		}
		if p.BackupEligible {
			f |= protocol.FlagBackupEligible
		}
		if p.BackupState {
			f |= protocol.FlagBackupState
		}
		ts := splitTransports(p.Transports)
		transports := make([]protocol.AuthenticatorTransport, 0, len(ts))
		for _, t := range ts {
			transports = append(transports, protocol.AuthenticatorTransport(t))
		}
		sc := p.SignCount
		if sc < 0 || sc > int64(^uint32(0)) {
			sc = 0
		}
		out = append(out, webauthn.Credential{
			ID:                p.CredentialID,
			PublicKey:         p.PublicKey,
			AttestationType:   p.AttestationType,
			AttestationFormat: p.AttestationFormat,
			Transport:         transports,
			Flags:             webauthn.NewCredentialFlags(f),
			Authenticator: webauthn.Authenticator{
				AAGUID:     p.AAGUID,
				SignCount:  uint32(sc),
				Attachment: protocol.AuthenticatorAttachment(p.Attachment),
			},
		})
	}
	return out
}

// waUser adapts an account to webauthn.User.
type waUser struct {
	handle  []byte
	name    string
	display string
	creds   []webauthn.Credential
}

func (u *waUser) WebAuthnID() []byte                         { return u.handle }
func (u *waUser) WebAuthnName() string                       { return u.name }
func (u *waUser) WebAuthnDisplayName() string                { return u.display }
func (u *waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// IsVerificationFailure reports whether err is a refusal about the response
// itself (as opposed to unavailability or an internal failure). The login and
// step-up paths count exactly these against the MFA rate limiter.
func IsVerificationFailure(err error) bool {
	return errors.Is(err, ErrVerifyFailed) || errors.Is(err, ErrCeremonyInvalid) || errors.Is(err, ErrNoPasskeys)
}
