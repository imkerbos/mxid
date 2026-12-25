package user

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/imkerbos/mxid/internal/bootstrap"
	"github.com/imkerbos/mxid/pkg/crypto"
	"github.com/imkerbos/mxid/pkg/dberr"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/event"
	"github.com/imkerbos/mxid/pkg/snowflake"
	"github.com/redis/go-redis/v9"
)

// Service errors.
var (
	ErrUserNotFound    = errors.New("user not found")
	ErrUsernameExists  = errors.New("username already exists")
	ErrEmailExists     = errors.New("email already exists")
	ErrPhoneExists     = errors.New("phone already exists")
	ErrInvalidPassword = errors.New("invalid password")
	ErrPasswordReused  = errors.New("password has been used recently")
	// ErrPasswordAlreadySet blocks the "set initial password" self-service path
	// on an account that already carries a usable password — such users must go
	// through ChangePassword (which verifies the old password) so the no-old-
	// password shortcut can never bypass credential checks on a normal account.
	ErrPasswordAlreadySet = errors.New("password already set")
	// ErrLicenseQuotaExceeded — admin tried to create a user beyond the
	// license MaxUsers limit. Maps to HTTP 402 / 403 at the handler.
	ErrLicenseQuotaExceeded = errors.New("license user quota exceeded")
	ErrWeakPassword         = errors.New("password does not meet complexity policy")
	// One sentinel per policy rule. ErrWeakPassword stays as the umbrella —
	// existing handlers match it with errors.Is and keep working — but each of
	// these carries its own catalogued code, so the SPA writes the sentence in
	// the reader's own language instead of printing whatever Go assembled.
	ErrPasswordTooShort    = fmt.Errorf("%w: too short", ErrWeakPassword)
	ErrPasswordNeedUpper   = fmt.Errorf("%w: needs an uppercase letter", ErrWeakPassword)
	ErrPasswordNeedLower   = fmt.Errorf("%w: needs a lowercase letter", ErrWeakPassword)
	ErrPasswordNeedDigit   = fmt.Errorf("%w: needs a digit", ErrWeakPassword)
	ErrPasswordNeedSpecial = fmt.Errorf("%w: needs a special character", ErrWeakPassword)
	ErrDetailNotFound      = errors.New("user detail not found")
	ErrIdentityNotFound    = errors.New("user identity not found")
	// ErrLastSuperAdmin blocks revoking the only remaining super_admin
	// of a tenant — without it the tenant becomes unmanageable.
	ErrLastSuperAdmin = errors.New("cannot revoke the last super admin of the tenant")
	// ErrExternalIDTaken means the external account is already bound to a live
	// user, so restoring or binding would move somebody else's login.
	ErrExternalIDTaken = errors.New("external id already bound")
	// ErrIdentityAlreadyBound means the binding is active; there is nothing to restore.
	ErrIdentityAlreadyBound = errors.New("identity already bound")
	// ErrIdentityOwnerDeleted refuses to restore a binding onto a soft-deleted
	// account. The restore would produce a live binding on a dead user — the
	// same orphan shape the delete-time identity sweep exists to eliminate, and
	// the shape that caused the 2026-08-10 lockout. The console's "show
	// deleted" user filter makes a deleted user's id trivially reachable, so
	// this is an ordinary mis-click, not an exotic path. It is recoverable:
	// restore the account first, then the binding.
	ErrIdentityOwnerDeleted = errors.New("restore the account before restoring its identity binding")
)

// PasswordPolicy is the runtime view user.Service uses for validation.
// Same shape as setting.PasswordPolicy but defined here so the user
// package doesn't import setting (would create a dep cycle with the
// adapter that provides it from cmd/server/main.go).
type PasswordPolicy struct {
	MinLength        int
	RequireUppercase bool
	RequireLowercase bool
	RequireNumber    bool
	RequireSpecial   bool
	HistoryCount     int
}

// PasswordPolicyProvider returns the active password policy for a tenant.
// Implementations read from setting.Service (DB) with YAML fallback. nil
// = the user.Service falls back to its yaml-derived defaults.
type PasswordPolicyProvider func(ctx context.Context, tenantID int64) PasswordPolicy

// Service provides business logic for user management.
// LicenseQuotaCheck returns ErrLicenseQuotaExceeded when creating one more
// user in this tenant would exceed the active license. nil = no quota
// (legacy / OSS).
type LicenseQuotaCheck func(ctx context.Context, tenantID int64) error

type Service struct {
	repo            Repository
	backupRepo      BackupCodeRepository
	idGen           *snowflake.Generator
	eventBus        *event.Bus
	config          *bootstrap.SecurityConfig
	masterKey       *crypto.MasterKey
	issuer          string
	clearMFALockout func(ctx context.Context, userID int64)
	pwdPolicy       PasswordPolicyProvider
	licenseQuota    LicenseQuotaCheck
	totpReplayRDB   *redis.Client
	// passkeyHeld / passkeyHolders are the passkey domain's answers, injected
	// because that domain imports this one. nil = no passkey domain wired.
	passkeyHeld    func(ctx context.Context, userID int64) (bool, error)
	passkeyHolders func(ctx context.Context, userIDs []int64) (map[int64]bool, error)
}

// SetPasskeyLookups wires the passkey domain into the two places this service
// reasons about "which second factors does the user hold": removing TOTP (the
// backup codes go only with the last factor) and the list view's MFA badge.
func (s *Service) SetPasskeyLookups(
	held func(ctx context.Context, userID int64) (bool, error),
	holders func(ctx context.Context, userIDs []int64) (map[int64]bool, error),
) {
	s.passkeyHeld = held
	s.passkeyHolders = holders
}

// SetLicenseQuotaCheck wires the runtime license-quota lookup. Called by
// main.go after the setting service is built.
func (s *Service) SetLicenseQuotaCheck(c LicenseQuotaCheck) { s.licenseQuota = c }

// SetPasswordPolicyProvider injects the runtime policy lookup. Called by
// main.go after the setting service is built; nil = stay on YAML.
func (s *Service) SetPasswordPolicyProvider(p PasswordPolicyProvider) {
	s.pwdPolicy = p
}

// activePasswordPolicy returns the runtime policy: DB if provider wired,
// else YAML. tenantID may be 0 for global checks.
func (s *Service) activePasswordPolicy(ctx context.Context, tenantID int64) PasswordPolicy {
	if s.pwdPolicy != nil {
		return s.pwdPolicy(ctx, tenantID)
	}
	return PasswordPolicy{
		MinLength:        s.config.Password.MinLength,
		RequireUppercase: s.config.Password.RequireUppercase,
		RequireLowercase: s.config.Password.RequireLowercase,
		RequireNumber:    s.config.Password.RequireNumber,
		RequireSpecial:   s.config.Password.RequireSpecial,
		HistoryCount:     s.config.Password.HistoryCount,
	}
}

// validatePassword enforces the runtime password complexity policy.
//
// Returns the sentinel for the rule that was broken, so the SPA can say which
// one in the reader's language. The English text on each sentinel is for logs
// and API clients; it is never what a browser user sees.
//
// The minimum length is a number the user needs ("至少 8 位", not "太短"), and a
// sentinel cannot carry it. It rides in Detail — see PasswordMinLength below,
// which the handlers pass to response.Error.
func (s *Service) validatePassword(ctx context.Context, tenantID int64, pwd string) error {
	p := s.activePasswordPolicy(ctx, tenantID)
	if p.MinLength > 0 && len(pwd) < p.MinLength {
		return errcode.WithDetail(ErrPasswordTooShort, strconv.Itoa(p.MinLength))
	}
	hasUpper, hasLower, hasDigit, hasSpecial := false, false, false, false
	for _, r := range pwd {
		switch {
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= '0' && r <= '9':
			hasDigit = true
		default:
			hasSpecial = true
		}
	}
	if p.RequireUppercase && !hasUpper {
		return ErrPasswordNeedUpper
	}
	if p.RequireLowercase && !hasLower {
		return ErrPasswordNeedLower
	}
	if p.RequireNumber && !hasDigit {
		return ErrPasswordNeedDigit
	}
	if p.RequireSpecial && !hasSpecial {
		return ErrPasswordNeedSpecial
	}
	return nil
}

// PasswordMinLength reports the minimum length the active policy demands, so a
// handler answering ErrPasswordTooShort can put the number in the response
// Detail. Without it the SPA can only say "too short" and leave the user
// guessing how much longer.
func (s *Service) PasswordMinLength(ctx context.Context, tenantID int64) int {
	return s.activePasswordPolicy(ctx, tenantID).MinLength
}

// SetBackupCodeRepository injects the backup-code storage post-construct
// so existing call sites of NewService don't have to grow another arg.
// Called by user.Register after wiring.
func (s *Service) SetBackupCodeRepository(r BackupCodeRepository) {
	s.backupRepo = r
}

// SetMFALockoutClearer injects a callback the admin "clear MFA lockout"
// endpoint calls to wipe the rate-limit counters. Avoids the user domain
// having to import Redis or authn directly.
func (s *Service) SetMFALockoutClearer(fn func(ctx context.Context, userID int64)) {
	s.clearMFALockout = fn
}

// ClearMFALockout invokes the injected clearer (no-op when not wired).
func (s *Service) ClearMFALockout(ctx context.Context, userID int64) {
	if s.clearMFALockout != nil {
		s.clearMFALockout(ctx, userID)
	}
}

// NewService creates a new user service.
//
// masterKey may be nil in tests; TOTP setup/verify will return ErrMasterKeyMissing
// in that case. issuer is the label embedded in otpauth URLs (and shown by
// authenticator apps); empty falls back to "MXID".
func NewService(
	repo Repository,
	idGen *snowflake.Generator,
	eventBus *event.Bus,
	config *bootstrap.SecurityConfig,
	masterKey *crypto.MasterKey,
	issuer string,
) *Service {
	if issuer == "" {
		issuer = "MXID"
	}
	return &Service{
		repo:      repo,
		idGen:     idGen,
		eventBus:  eventBus,
		config:    config,
		masterKey: masterKey,
		issuer:    issuer,
	}
}

// RecordPIIView publishes a UserPIIView audit event when an admin reads
// another user's full PII bundle. Self-views must be filtered by the
// caller — this always emits.
func (s *Service) RecordPIIView(ctx context.Context, actorID, tenantID, targetID int64, fields []string) {
	if s.eventBus == nil {
		return
	}
	s.eventBus.Publish(ctx, event.Event{
		Type: event.UserPIIView,
		Payload: map[string]any{
			"user_id":   actorID,
			"target_id": targetID,
			"tenant_id": tenantID,
			"fields":    fields,
		},
	})
}

// SetSuperAdmin flips the user's is_super_admin flag and emits the
// corresponding grant/revoke audit event. Returns ErrUserNotFound when
// the target does not exist. Refuses to revoke the last super admin of
// a tenant (license-defence convention — every tenant must keep at least
// one super admin or be unmanageable).
func (s *Service) SetSuperAdmin(ctx context.Context, actorID, tenantID, targetID int64, makeSuper bool) error {
	target, err := s.repo.GetByID(ctx, targetID)
	if err != nil {
		return ErrUserNotFound
	}
	if target.TenantID != tenantID {
		// Cross-tenant grant is a hard no — super_admin scope is per
		// tenant; the X-Tenant-ID override middleware already restricts
		// what's visible, but defend in depth here.
		return ErrUserNotFound
	}
	if target.IsSuperAdmin == makeSuper {
		return nil // idempotent
	}
	if !makeSuper {
		remaining, err := s.repo.CountSuperAdmins(ctx, tenantID)
		if err != nil {
			return fmt.Errorf("count super admins: %w", err)
		}
		if remaining <= 1 {
			return ErrLastSuperAdmin
		}
	}
	if err := s.repo.SetSuperAdmin(ctx, targetID, makeSuper); err != nil {
		return fmt.Errorf("set super admin: %w", err)
	}
	evt := event.UserSuperAdminRevoke
	if makeSuper {
		evt = event.UserSuperAdminGrant
	}
	s.eventBus.Publish(ctx, event.Event{
		Type: evt,
		Payload: map[string]any{
			"user_id":   actorID,
			"target_id": targetID,
			"tenant_id": tenantID,
			"username":  target.Username,
		},
	})
	return nil
}

// ListSuperAdmins returns the active super-admin users of the tenant. Read-only
// helper used by the permission domain to render the super_admin role's member
// list from the authoritative is_super_admin flag.
func (s *Service) ListSuperAdmins(ctx context.Context, tenantID int64) ([]*User, error) {
	return s.repo.ListSuperAdmins(ctx, tenantID)
}

// Create creates a new user with hashed password and detail record.
func (s *Service) Create(ctx context.Context, tenantID int64, req *CreateUserRequest) (*User, error) {
	// License quota — admin can cap users via license settings. Checked
	// before uniqueness queries so the early-rejection is fast.
	if s.licenseQuota != nil {
		if err := s.licenseQuota(ctx, tenantID); err != nil {
			return nil, err
		}
	}

	// Check username uniqueness
	if _, err := s.repo.GetByUsername(ctx, tenantID, req.Username); err == nil {
		return nil, ErrUsernameExists
	} else if !dberr.IsNotFound(err) {
		return nil, fmt.Errorf("check username: %w", err)
	}

	// Check email uniqueness if provided
	if req.Email != nil && *req.Email != "" {
		if taken, err := EmailTaken(ctx, s.repo, tenantID, *req.Email, 0); err != nil {
			return nil, err
		} else if taken {
			return nil, ErrEmailExists
		}
	}

	// Check phone uniqueness if provided
	if req.Phone != nil && *req.Phone != "" {
		if _, err := s.repo.GetByPhone(ctx, tenantID, *req.Phone); err == nil {
			return nil, ErrPhoneExists
		} else if !dberr.IsNotFound(err) {
			return nil, fmt.Errorf("check phone: %w", err)
		}
	}

	// Enforce password complexity policy BEFORE hashing — bcrypt cost is
	// non-trivial so reject weak passwords early.
	if err := s.validatePassword(ctx, tenantID, req.Password); err != nil {
		return nil, err
	}

	// Hash password
	hash, err := crypto.HashPassword(req.Password)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}

	now := time.Now()
	status := StatusActive
	if req.Status != nil {
		status = *req.Status
	}

	user := &User{
		ID:                s.idGen.Generate(),
		TenantID:          tenantID,
		Username:          req.Username,
		Email:             req.Email,
		Phone:             req.Phone,
		DisplayName:       req.DisplayName,
		PasswordHash:      hash,
		Status:            status,
		PasswordChangedAt: &now,
		CreatedAt:         now,
		UpdatedAt:         now,
	}

	// Empty detail record + initial password history, written together with the
	// user in one transaction so a partial failure never orphans the user row.
	detail := &UserDetail{
		ID:        s.idGen.Generate(),
		UserID:    user.ID,
		CreatedAt: now,
		UpdatedAt: now,
	}
	pwdHistory := &UserPasswordHistory{
		ID:           s.idGen.Generate(),
		UserID:       user.ID,
		PasswordHash: hash,
		CreatedAt:    now,
	}
	if err := s.repo.CreateWithProfile(ctx, user, detail, pwdHistory); err != nil {
		return nil, fmt.Errorf("create user: %w", err)
	}

	// Publish event. Email + display_name carried in the payload so async
	// listeners (welcome mailer, audit, downstream sync) don't need a
	// second DB round-trip.
	emailVal := ""
	if user.Email != nil {
		emailVal = *user.Email
	}
	displayVal := ""
	if user.DisplayName != nil {
		displayVal = *user.DisplayName
	}
	s.eventBus.Publish(ctx, event.Event{
		Type: event.UserCreated,
		Payload: map[string]any{
			"user_id":      user.ID,
			"tenant_id":    tenantID,
			"username":     user.Username,
			"email":        emailVal,
			"display_name": displayVal,
		},
	})

	return user, nil
}

// GetByID retrieves a user by ID.
func (s *Service) GetByID(ctx context.Context, id int64) (*User, error) {
	user, err := s.repo.GetByID(ctx, id)
	if err != nil {
		if dberr.IsNotFound(err) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("get user: %w", err)
	}
	return user, nil
}

// changedContactFields names the contact fields req would change on u, by the
// rule Update writes them: nil and "" both leave the field alone, and anything
// else is compared as sent.
func changedContactFields(u *User, req *UpdateUserRequest) []string {
	differs := func(cur, next *string) bool {
		return next != nil && *next != "" && (cur == nil || *cur != *next)
	}
	var fields []string
	if differs(u.Email, req.Email) {
		fields = append(fields, "email")
	}
	if differs(u.Phone, req.Phone) {
		fields = append(fields, "phone")
	}
	return fields
}

// Update modifies a user's mutable fields.
func (s *Service) Update(ctx context.Context, id int64, tenantID int64, req *UpdateUserRequest) (*User, error) {
	user, err := s.repo.GetByID(ctx, id)
	if err != nil {
		if dberr.IsNotFound(err) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("get user: %w", err)
	}

	// Only what the request changes is written. A value sent back as it was
	// read is not a change, and must not undo one made since.
	columns := map[string]any{}

	contact := changedContactFields(user, req)

	// Check email uniqueness if changed
	if req.Email != nil && *req.Email != "" {
		changed := slices.Contains(contact, "email")
		if changed {
			if taken, err := EmailTaken(ctx, s.repo, tenantID, *req.Email, id); err != nil {
				return nil, err
			} else if taken {
				return nil, ErrEmailExists
			}
		}
		// Nobody has proved they hold a new address. A new case is the same one.
		if user.Email == nil || !strings.EqualFold(*user.Email, *req.Email) {
			user.EmailVerified = false
			user.EmailVerifiedAt = nil
		}
		user.Email = req.Email
		if changed {
			columns["email"] = user.Email
			// Always with the address: the flag speaks for that one only.
			columns["email_verified"] = user.EmailVerified
			columns["email_verified_at"] = user.EmailVerifiedAt
		}
	}

	// Check phone uniqueness if changed
	if req.Phone != nil && *req.Phone != "" {
		if slices.Contains(contact, "phone") {
			if _, err := s.repo.GetByPhone(ctx, tenantID, *req.Phone); err == nil {
				return nil, ErrPhoneExists
			} else if !dberr.IsNotFound(err) {
				return nil, fmt.Errorf("check phone: %w", err)
			}
			columns["phone"] = req.Phone
		}
		user.Phone = req.Phone
	}

	if req.DisplayName != nil {
		if user.DisplayName == nil || *user.DisplayName != *req.DisplayName {
			columns["display_name"] = req.DisplayName
		}
		user.DisplayName = req.DisplayName
	}
	if req.Avatar != nil {
		if user.Avatar == nil || *user.Avatar != *req.Avatar {
			columns["avatar"] = req.Avatar
		}
		user.Avatar = req.Avatar
	}
	// The console forms send the status back on every save, so only a different
	// one counts as a change of status.
	statusChanged := req.Status != nil && user.Status != *req.Status
	if statusChanged {
		columns["status"] = *req.Status
		user.Status = *req.Status
	}

	user.UpdatedAt = time.Now()

	if err := s.repo.UpdateFields(ctx, id, columns); err != nil {
		if dberr.IsNotFound(err) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("update user: %w", err)
	}

	// tenant_id lets the dynamic-group resync handler recompute the right
	// tenant's rules when a user attribute a rule keys on (status, etc.) changes.
	payload := map[string]any{"user_id": user.ID, "tenant_id": user.TenantID}
	if len(contact) > 0 {
		// Names only: the trail says the address moved, not where to.
		payload["fields"] = contact
	}
	s.eventBus.Publish(ctx, event.Event{
		Type:    event.UserUpdated,
		Payload: payload,
	})
	if statusChanged {
		s.publishStatusChange(ctx, user.ID, user.TenantID, user.Status)
	}

	return user, nil
}

// Delete soft-deletes a user.
func (s *Service) Delete(ctx context.Context, id int64) error {
	if _, err := s.repo.GetByID(ctx, id); err != nil {
		if dberr.IsNotFound(err) {
			return ErrUserNotFound
		}
		return fmt.Errorf("get user: %w", err)
	}

	// Sweep the identity bindings first. The FK is ON DELETE CASCADE but a soft
	// delete is an UPDATE, which never fires it. Order matters: if the sweep
	// succeeds and the user delete then fails, the recoverable state is "user
	// present, bindings restorable". The reverse leaves orphaned bindings
	// pointing at a user nobody can load — the shape that wedged Lark login.
	if err := s.repo.SoftDeleteIdentitiesByUser(ctx, id); err != nil {
		return fmt.Errorf("sweep identities: %w", err)
	}

	if err := s.repo.Delete(ctx, id); err != nil {
		return fmt.Errorf("delete user: %w", err)
	}

	s.eventBus.Publish(ctx, event.Event{
		Type:    event.UserDeleted,
		Payload: map[string]any{"user_id": id},
	})

	return nil
}

// wasSuperAdmin reads the super-admin flag of an account even when it is
// deleted. An unknown id is nobody's; RestoreUser answers that with a 404.
func (s *Service) wasSuperAdmin(ctx context.Context, id int64) (bool, error) {
	u, err := s.repo.GetAnyByID(ctx, id)
	if err != nil {
		if dberr.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("get user: %w", err)
	}
	return u.IsSuperAdmin, nil
}

// RestoreUser undoes a soft delete. Identity bindings are NOT restored — that
// is a separate, separately-audited decision made per binding on the user
// detail page (see RestoreIdentity).
func (s *Service) RestoreUser(ctx context.Context, id int64) error {
	// A restored user counts against the license like a created one. Without
	// this, delete-then-restore was a way past the user cap. The check is
	// platform-wide, so it takes no tenant.
	if s.licenseQuota != nil {
		if err := s.licenseQuota(ctx, 0); err != nil {
			return err
		}
	}
	// The username, address or phone may have gone to somebody else since the
	// delete. An account that was never deleted finds itself, hence the ids.
	u, err := s.repo.GetAnyByID(ctx, id)
	if err != nil {
		if dberr.IsNotFound(err) {
			return ErrUserNotFound
		}
		return fmt.Errorf("get user: %w", err)
	}
	if holder, err := s.repo.GetByUsername(ctx, u.TenantID, u.Username); err == nil {
		if holder.ID != id {
			return ErrUsernameExists
		}
	} else if !dberr.IsNotFound(err) {
		return fmt.Errorf("check username: %w", err)
	}
	if u.Email != nil && *u.Email != "" {
		if taken, err := EmailTaken(ctx, s.repo, u.TenantID, *u.Email, id); err != nil {
			return err
		} else if taken {
			return ErrEmailExists
		}
	}
	if u.Phone != nil && *u.Phone != "" {
		if holder, err := s.repo.GetByPhone(ctx, u.TenantID, *u.Phone); err == nil {
			if holder.ID != id {
				return ErrPhoneExists
			}
		} else if !dberr.IsNotFound(err) {
			return fmt.Errorf("check phone: %w", err)
		}
	}
	if err := s.repo.RestoreUser(ctx, id); err != nil {
		if dberr.IsNotFound(err) {
			return ErrUserNotFound
		}
		return err
	}
	s.eventBus.Publish(ctx, event.Event{
		Type:    event.UserUpdated,
		Payload: map[string]any{"user_id": id, "action": "user_restored"},
	})
	return nil
}

// List returns a paginated list of users.
func (s *Service) List(ctx context.Context, tenantID int64, params ListParams) ([]*User, int64, error) {
	users, total, err := s.repo.List(ctx, tenantID, params)
	if err != nil {
		return nil, 0, fmt.Errorf("list users: %w", err)
	}
	return users, total, nil
}

// UpdateStatus updates a user's status.
func (s *Service) UpdateStatus(ctx context.Context, id int64, status int) error {
	if err := s.repo.UpdateStatus(ctx, id, status); err != nil {
		if dberr.IsNotFound(err) {
			return ErrUserNotFound
		}
		return fmt.Errorf("update status: %w", err)
	}

	// Carry tenant_id so a status-keyed dynamic group can resync. Best-effort:
	// a lookup miss just omits it (the resync handler no-ops on tenant 0).
	var tenantID int64
	if u, err := s.repo.GetByID(ctx, id); err == nil {
		tenantID = u.TenantID
	}
	s.publishStatusChange(ctx, id, tenantID, status)

	return nil
}

// publishStatusChange reports the status an administrator gave an account.
// Ending the account's sessions, the audit trail and the lockout count all hang
// on this event, so every update that writes the column must publish it. status
// stays an int: the session subscriber ignores any other type.
func (s *Service) publishStatusChange(ctx context.Context, id, tenantID int64, status int) {
	eventType := event.UserUpdated
	if status == StatusLocked {
		eventType = event.UserLocked
	} else if status == StatusActive {
		// Could be an unlock if the previous status was Locked
		eventType = event.UserUnlocked
	}
	s.eventBus.Publish(ctx, event.Event{
		Type:    eventType,
		Payload: map[string]any{"user_id": id, "status": status, "tenant_id": tenantID},
	})
}

// ChangePassword verifies the old password, checks history, and sets a new password.
func (s *Service) ChangePassword(ctx context.Context, id int64, req *ChangePasswordRequest) error {
	user, err := s.repo.GetByID(ctx, id)
	if err != nil {
		if dberr.IsNotFound(err) {
			return ErrUserNotFound
		}
		return fmt.Errorf("get user: %w", err)
	}

	// Verify old password
	if !crypto.CheckPassword(req.OldPassword, user.PasswordHash) {
		return ErrInvalidPassword
	}

	// Complexity policy check (DB-backed when wired).
	if err := s.validatePassword(ctx, user.TenantID, req.NewPassword); err != nil {
		return err
	}

	// Check password history
	if err := s.checkPasswordHistory(ctx, id, req.NewPassword); err != nil {
		return err
	}

	// Hash new password
	hash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}

	if err := s.repo.UpdatePassword(ctx, id, hash); err != nil {
		return fmt.Errorf("update password: %w", err)
	}

	// Save to history
	pwdHistory := &UserPasswordHistory{
		ID:           s.idGen.Generate(),
		UserID:       id,
		PasswordHash: hash,
		CreatedAt:    time.Now(),
	}
	if err := s.repo.CreatePasswordHistory(ctx, pwdHistory); err != nil {
		return fmt.Errorf("create password history: %w", err)
	}

	s.eventBus.Publish(ctx, event.Event{
		Type:    event.UserPasswordChanged,
		Payload: map[string]any{"user_id": id},
	})

	return nil
}

// SetInitialPassword sets a first-time password for an account that has none —
// typically one provisioned via an external IdP (e.g. Lark). Unlike
// ChangePassword it needs no old password (there is none to verify), but it
// REFUSES when the account already carries a usable password, so the no-old-
// password shortcut can never be used to hijack a normal account's credential.
// After this the user has genuine dual login: external IdP OR username+password.
func (s *Service) SetInitialPassword(ctx context.Context, id int64, newPassword string) error {
	u, err := s.repo.GetByID(ctx, id)
	if err != nil {
		if dberr.IsNotFound(err) {
			return ErrUserNotFound
		}
		return fmt.Errorf("get user: %w", err)
	}

	// Guard: only accounts with no local password may take this path.
	if crypto.HasUsablePassword(u.PasswordHash) {
		return ErrPasswordAlreadySet
	}

	// Same complexity + history policies as any other password write.
	if err := s.validatePassword(ctx, u.TenantID, newPassword); err != nil {
		return err
	}
	if err := s.checkPasswordHistory(ctx, id, newPassword); err != nil {
		return err
	}

	hash, err := crypto.HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}
	if err := s.repo.UpdatePassword(ctx, id, hash); err != nil {
		return fmt.Errorf("update password: %w", err)
	}

	pwdHistory := &UserPasswordHistory{
		ID:           s.idGen.Generate(),
		UserID:       id,
		PasswordHash: hash,
		CreatedAt:    time.Now(),
	}
	if err := s.repo.CreatePasswordHistory(ctx, pwdHistory); err != nil {
		return fmt.Errorf("create password history: %w", err)
	}

	s.eventBus.Publish(ctx, event.Event{
		Type:    event.UserPasswordChanged,
		Payload: map[string]any{"user_id": id},
	})

	return nil
}

// ResetPassword sets a new password without verifying the old one (admin action).
//
// req.MustChange defaults to true — the reset forces the user to pick a new
// password on their next login so a leaked temp password can't be reused.
// Pass MustChange=false explicitly for system accounts where there's no
// interactive flow to satisfy the prompt.
func (s *Service) ResetPassword(ctx context.Context, id int64, req *ResetPasswordRequest) error {
	u, err := s.repo.GetByID(ctx, id)
	if err != nil {
		if dberr.IsNotFound(err) {
			return ErrUserNotFound
		}
		return fmt.Errorf("get user: %w", err)
	}

	// Admin-initiated, but complexity + history policies still apply.
	if err := s.validatePassword(ctx, u.TenantID, req.NewPassword); err != nil {
		return err
	}
	if err := s.checkPasswordHistory(ctx, id, req.NewPassword); err != nil {
		return err
	}

	hash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}

	mustChange := true
	if req.MustChange != nil {
		mustChange = *req.MustChange
	}

	// One transaction: the three writes are a single decision. Split, a failure
	// after the hash landed left the temporary password permanent (no
	// must-change flag) or reusable forever (no history row) — both silent, both
	// weakening the account the reset was meant to secure.
	pwdHistory := &UserPasswordHistory{
		ID:           s.idGen.Generate(),
		UserID:       id,
		PasswordHash: hash,
		CreatedAt:    time.Now(),
	}
	if err := s.repo.ResetPasswordTx(ctx, id, hash, mustChange, pwdHistory); err != nil {
		return err
	}

	s.eventBus.Publish(ctx, event.Event{
		Type:    event.UserPasswordChanged,
		Payload: map[string]any{"user_id": id, "admin_reset": true},
	})

	return nil
}

// requireUser fetches the parent user via the tenant-scoped repo so the
// tenantscope plugin appends tenant_id=?. A cross-tenant userID resolves to
// ErrRecordNotFound, which we surface as ErrUserNotFound. This is the
// parent-ownership guard the tenant-less child tables (mxid_user_detail,
// mxid_user_mfa, mxid_user_mfa_backup_code) rely on, since the column plugin
// cannot filter them directly.
func (s *Service) requireUser(ctx context.Context, userID int64) error {
	if _, err := s.repo.GetByID(ctx, userID); err != nil {
		if dberr.IsNotFound(err) {
			return ErrUserNotFound
		}
		return fmt.Errorf("get user: %w", err)
	}
	return nil
}

// GetDetail retrieves a user's detail record.
func (s *Service) GetDetail(ctx context.Context, userID int64) (*UserDetail, error) {
	if err := s.requireUser(ctx, userID); err != nil {
		return nil, err
	}
	detail, err := s.repo.GetDetailByUserID(ctx, userID)
	if err != nil {
		if dberr.IsNotFound(err) {
			return nil, ErrDetailNotFound
		}
		return nil, fmt.Errorf("get user detail: %w", err)
	}
	return detail, nil
}

// UpdateDetail updates a user's detail record.
func (s *Service) UpdateDetail(ctx context.Context, detail *UserDetail) error {
	detail.UpdatedAt = time.Now()
	if err := s.repo.UpdateDetail(ctx, detail); err != nil {
		return fmt.Errorf("update user detail: %w", err)
	}
	return nil
}

// UpsertDetail applies UpdateDetailRequest to a user's detail record.
//
// Creates the row if missing — Create() seeds one but legacy users may not
// have one yet. Pointer fields are treated as patch semantics: nil leaves
// the existing value untouched; explicit "" clears the field.
func (s *Service) UpsertDetail(ctx context.Context, userID int64, req *UpdateDetailRequest) (*UserDetail, error) {
	usr, err := s.repo.GetByID(ctx, userID)
	if err != nil {
		if dberr.IsNotFound(err) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("get user: %w", err)
	}

	detail, err := s.repo.GetDetailByUserID(ctx, userID)
	created := false
	if err != nil {
		if !dberr.IsNotFound(err) {
			return nil, fmt.Errorf("get user detail: %w", err)
		}
		now := time.Now()
		detail = &UserDetail{
			ID:        s.idGen.Generate(),
			UserID:    userID,
			CreatedAt: now,
			UpdatedAt: now,
		}
		created = true
	}

	if req.Gender != nil {
		detail.Gender = req.Gender
	}
	if req.Birthday != nil {
		v := *req.Birthday
		if v == "" {
			detail.Birthday = nil
		} else {
			detail.Birthday = &v
		}
	}
	if req.Address != nil {
		v := *req.Address
		if v == "" {
			detail.Address = nil
		} else {
			detail.Address = &v
		}
	}
	if req.EmployeeNo != nil {
		v := *req.EmployeeNo
		if v == "" {
			detail.EmployeeNo = nil
		} else {
			detail.EmployeeNo = &v
		}
	}
	if req.JobTitle != nil {
		v := *req.JobTitle
		if v == "" {
			detail.JobTitle = nil
		} else {
			detail.JobTitle = &v
		}
	}
	if req.Department != nil {
		v := *req.Department
		if v == "" {
			detail.Department = nil
		} else {
			detail.Department = &v
		}
	}
	detail.UpdatedAt = time.Now()

	if created {
		if err := s.repo.CreateDetail(ctx, detail); err != nil {
			return nil, fmt.Errorf("create user detail: %w", err)
		}
	} else {
		if err := s.repo.UpdateDetail(ctx, detail); err != nil {
			return nil, fmt.Errorf("update user detail: %w", err)
		}
	}

	// A detail change (department / job_title / employee_no) can flip membership
	// of a dynamic group whose rule keys on it. Emit UserUpdated so the group
	// resync handler recomputes; without this the group stays stale until an
	// unrelated org event or a manual re-sync.
	s.eventBus.Publish(ctx, event.Event{
		Type:    event.UserUpdated,
		Payload: map[string]any{"user_id": userID, "tenant_id": usr.TenantID},
	})

	return detail, nil
}

// UnbindIdentity removes a third-party identity binding for a user.
// Returns ErrIdentityNotFound when the row does not exist (or belongs to
// another user — the repo query is scoped to both ids).
func (s *Service) UnbindIdentity(ctx context.Context, userID, identityID int64) error {
	if err := s.repo.DeleteIdentity(ctx, userID, identityID); err != nil {
		if dberr.IsNotFound(err) {
			return ErrIdentityNotFound
		}
		return fmt.Errorf("delete identity: %w", err)
	}
	s.eventBus.Publish(ctx, event.Event{
		Type:    event.UserUpdated,
		Payload: map[string]any{"user_id": userID, "action": "identity_unbound", "identity_id": identityID},
	})
	return nil
}

// ListDeletedIdentities returns bindings an admin previously unbound.
func (s *Service) ListDeletedIdentities(ctx context.Context, userID int64) ([]*UserIdentity, error) {
	return s.repo.ListDeletedIdentities(ctx, userID)
}

// RestoreIdentity undoes an unbind. Emits identity_restored so the audit trail
// shows who handed the external login back and when.
//
// The owner must still be live. repo.RestoreIdentity checks that the external
// id is free and that the row belongs to userID, but never that userID is a
// user anyone can still load — so restoring a binding on a soft-deleted account
// used to succeed, recreating exactly the orphan (live binding, dead owner)
// that Service.Delete's sweep removes. Refused with a message naming the fix,
// because unlike the login path the console CAN act on it: restore the account
// from the user list, then restore the binding.
func (s *Service) RestoreIdentity(ctx context.Context, userID, identityID int64) error {
	if _, err := s.repo.GetByID(ctx, userID); err != nil {
		if dberr.IsNotFound(err) {
			return ErrIdentityOwnerDeleted
		}
		return fmt.Errorf("load identity owner: %w", err)
	}
	if err := s.repo.RestoreIdentity(ctx, userID, identityID); err != nil {
		if dberr.IsNotFound(err) {
			return ErrIdentityNotFound
		}
		return err
	}
	s.eventBus.Publish(ctx, event.Event{
		Type:    event.UserUpdated,
		Payload: map[string]any{"user_id": userID, "action": "identity_restored", "identity_id": identityID},
	})
	return nil
}

// LockUser locks a user account (admin action), recording the reason in the
// emitted UserLocked event. Independent of the auto-lockout flow (which is
// driven by failed-login counters) so audit can distinguish admin actions
// from policy-driven lockouts.
func (s *Service) LockUser(ctx context.Context, id int64, reason string, actorID int64) error {
	if err := s.repo.UpdateStatus(ctx, id, StatusLocked); err != nil {
		if dberr.IsNotFound(err) {
			return ErrUserNotFound
		}
		return fmt.Errorf("lock user: %w", err)
	}
	s.eventBus.Publish(ctx, event.Event{
		Type: event.UserLocked,
		Payload: map[string]any{
			"user_id": id,
			// The account's new status, reported so subscribers can tell an
			// administrative lock from the brute-force limiter's — the limiter
			// publishes the same event type but never touches the column, so
			// only the administrative paths carry `status`. Session revocation
			// keys off exactly that (see revokeUserSessions in app/run.go);
			// revoking on a policy lockout would let an attacker throw someone
			// out of a live session by failing logins against their username.
			"status":   StatusLocked,
			"reason":   reason,
			"source":   "admin",
			"actor_id": actorID,
		},
	})
	return nil
}

// UnlockUser flips a locked account back to active. Also clears the
// failed-login counter so the user can log in immediately without waiting
// for the lockout window to elapse.
func (s *Service) UnlockUser(ctx context.Context, id int64, actorID int64) error {
	if err := s.repo.UpdateStatus(ctx, id, StatusActive); err != nil {
		if dberr.IsNotFound(err) {
			return ErrUserNotFound
		}
		return fmt.Errorf("unlock user: %w", err)
	}
	s.eventBus.Publish(ctx, event.Event{
		Type: event.UserUnlocked,
		Payload: map[string]any{
			"user_id":  id,
			"source":   "admin",
			"actor_id": actorID,
		},
	})
	return nil
}

// BatchAction applies a single admin action to a set of users. Errors are
// accumulated per-user — one failing ID does not abort the others. Treats
// the operation as best-effort: returns nil error overall but a populated
// errors slice so the caller can show "5 succeeded, 2 failed: ..." in the UI.
func (s *Service) BatchAction(ctx context.Context, ids []int64, action BatchAction, actorID int64) (*BatchUsersResponse, error) {
	resp := &BatchUsersResponse{Errors: []BatchItemError{}}
	for _, id := range ids {
		var err error
		switch action {
		case BatchActionEnable:
			err = s.UpdateStatus(ctx, id, StatusActive)
		case BatchActionDisable:
			err = s.UpdateStatus(ctx, id, StatusDisabled)
		case BatchActionDelete:
			err = s.Delete(ctx, id)
		default:
			return nil, fmt.Errorf("unknown batch action: %s", action)
		}
		if err != nil {
			resp.Errors = append(resp.Errors, BatchItemError{ID: id, Error: err.Error()})
			continue
		}
		resp.Affected++
	}
	if actorID != 0 {
		s.eventBus.Publish(ctx, event.Event{
			Type: event.UserUpdated,
			Payload: map[string]any{
				"action":   "batch_" + string(action),
				"actor_id": actorID,
				"affected": resp.Affected,
				"failed":   len(resp.Errors),
			},
		})
	}
	return resp, nil
}

// DeleteMFA force-removes an MFA factor for a user. Admin operation; bypasses
// the self-service flow that requires the user to verify a code first.
func (s *Service) DeleteMFA(ctx context.Context, userID int64, mfaType string) error {
	if err := s.requireUser(ctx, userID); err != nil {
		return err
	}
	// Removing TOTP nukes the backup codes too — leaving stale codes alive after
	// the factor is gone is a silent way to weaken the account's security
	// posture, so the two deletes share a transaction. Previously the backup-code
	// delete ran separately with its error discarded, which turned "MFA removed"
	// into "MFA removed, backup codes still authenticate".
	//
	// Only when TOTP was the LAST factor, though: a user who still holds a
	// passkey keeps the backup codes as that passkey's recovery path, the same
	// rule the passkey delete path applies. The lookup fails closed: on error
	// nothing is deleted.
	keepCodes := false
	if mfaType == MFATypeTotp && s.passkeyHeld != nil {
		held, err := s.passkeyHeld(ctx, userID)
		if err != nil {
			return fmt.Errorf("check remaining factors: %w", err)
		}
		keepCodes = held
	}
	remove := s.repo.DeleteMFA
	if mfaType == MFATypeTotp && !keepCodes {
		remove = s.repo.DeleteMFATx
	}
	if err := remove(ctx, userID, mfaType); err != nil {
		if dberr.IsNotFound(err) {
			return ErrMFAFactorNotFound
		}
		return fmt.Errorf("delete mfa: %w", err)
	}
	s.eventBus.Publish(ctx, event.Event{
		Type:    event.UserUpdated,
		Payload: map[string]any{"user_id": userID, "action": "mfa_removed", "type": mfaType},
	})
	return nil
}

// ListIdentities returns all identity bindings for a user.
//
// Returns an empty (non-nil) slice when the user has no bindings so JSON
// encoders emit `[]` instead of `null` — keeps frontend list rendering free
// of nil-guards.
func (s *Service) ListIdentities(ctx context.Context, userID int64) ([]*UserIdentity, error) {
	identities, err := s.repo.ListIdentities(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("list identities: %w", err)
	}
	if identities == nil {
		identities = []*UserIdentity{}
	}
	return identities, nil
}

// ListMFA returns all MFA configurations for a user.
//
// Returns an empty (non-nil) slice when the user has not enrolled any factor.
// MFAEnabledByUserIDs returns the set of users (from the list) with a verified
// MFA method. Batched for the list view's MFA badge (no N+1).
//
// A passkey counts as a factor: a passkey-only user is MFA-enabled.
func (s *Service) MFAEnabledByUserIDs(ctx context.Context, userIDs []int64) (map[int64]bool, error) {
	out, err := s.repo.MFAEnabledByUserIDs(ctx, userIDs)
	if err != nil || s.passkeyHolders == nil {
		return out, err
	}
	pk, err := s.passkeyHolders(ctx, userIDs)
	if err != nil {
		return nil, fmt.Errorf("batch passkey lookup: %w", err)
	}
	for id, ok := range pk {
		if ok {
			out[id] = true
		}
	}
	return out, nil
}

func (s *Service) ListMFA(ctx context.Context, userID int64) ([]*UserMFA, error) {
	if err := s.requireUser(ctx, userID); err != nil {
		return nil, err
	}
	mfas, err := s.repo.ListMFA(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("list mfa: %w", err)
	}
	if mfas == nil {
		mfas = []*UserMFA{}
	}
	for _, m := range mfas {
		// Enrollment bookkeeping (see pendingTOTP), not a setting to show.
		if !m.Verified {
			m.Config = nil
		}
	}
	return mfas, nil
}

// checkPasswordHistory verifies the new password hasn't been used recently.
func (s *Service) checkPasswordHistory(ctx context.Context, userID int64, newPassword string) error {
	// Use runtime policy so admins can tighten/loosen history via DB.
	// Tenant ID is looked up from the user; cheap because the caller
	// already loaded it just above us. We re-fetch here to keep the
	// helper self-contained.
	u, _ := s.repo.GetByID(ctx, userID)
	tid := int64(0)
	if u != nil {
		tid = u.TenantID
	}
	historyCount := s.activePasswordPolicy(ctx, tid).HistoryCount
	if historyCount <= 0 {
		return nil
	}

	history, err := s.repo.GetPasswordHistory(ctx, userID, historyCount)
	if err != nil {
		return fmt.Errorf("get password history: %w", err)
	}

	for _, h := range history {
		if crypto.CheckPassword(newPassword, h.PasswordHash) {
			return ErrPasswordReused
		}
	}

	return nil
}
