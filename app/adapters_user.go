package app

// User-domain adapters used by authn / external IdP wiring and the
// dbTenantResolver helper used by all protocol modules.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/imkerbos/mxid/internal/bootstrap"
	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/internal/domain/setting"
	"github.com/imkerbos/mxid/internal/domain/user"
	"github.com/imkerbos/mxid/pkg/ee/registry"
	"github.com/imkerbos/mxid/pkg/tenantscope"
	"go.uber.org/zap"
)

// errExternalLoginRefused is all an external sign-in learns when the account
// may not sign in. It must not say what state the account is in; the login
// record does.
var errExternalLoginRefused = errors.New("external sign-in refused")

// externalLoginGate applies password sign-in's account-status rule to external
// sign-ins.
type externalLoginGate struct {
	engine *authn.Engine
	logger *zap.Logger
}

// check refuses userID unless the account may sign in. clientIP is empty at the
// callback, whose seam does not carry it.
func (g externalLoginGate) check(ctx context.Context, tenantID, userID int64, clientIP, authType, stage string) error {
	err := g.engine.RequireActiveAccount(ctx, userID, &authn.AuthRequest{
		TenantID: tenantID, AuthType: authType, Credentials: nil, ClientIP: clientIP, UserAgent: "",
	}, stage)
	if err != nil {
		g.logger.Warn("external sign-in refused", zap.Int64("user_id", userID), zap.Error(err))
		return errExternalLoginRefused
	}
	return nil
}

// verifyTOTP is the parked step's proof (MFA challenge or identity link)
// followed by a fresh status check: the account can be disabled while the step
// waits, and a matched link candidate has not been checked at all before this.
// The proof comes first, so only the account's holder can reach the refusal.
func (g externalLoginGate) verifyTOTP(ctx context.Context, userID int64, clientIP, code string) error {
	if err := g.engine.VerifyStepUp(ctx, userID, clientIP, code); err != nil {
		return err
	}
	return g.checkParked(ctx, userID, clientIP)
}

// verifyPasskey is verifyTOTP for a passkey answer.
func (g externalLoginGate) verifyPasskey(ctx context.Context, purpose, pendingToken string, userID int64, clientIP, ceremony string, credential []byte) error {
	if err := g.engine.VerifyPasskeyFederated(ctx, purpose, pendingToken, userID, clientIP, ceremony, credential); err != nil {
		return err
	}
	return g.checkParked(ctx, userID, clientIP)
}

// checkParked re-checks the account of a parked step. The step's seam does not
// name the provider, hence the generic auth type.
func (g externalLoginGate) checkParked(ctx context.Context, userID int64, clientIP string) error {
	scope, _ := tenantscope.From(ctx)
	return g.check(ctx, scope.TenantID, userID, clientIP, "external", "mfa")
}

type userExternalResolver struct {
	userModule *user.Module
	gate       externalLoginGate
}

func newUserExternalResolver(userModule *user.Module, gate externalLoginGate) *userExternalResolver {
	return &userExternalResolver{userModule: userModule, gate: gate}
}

func (a *userExternalResolver) Resolve(ctx context.Context, in *registry.ResolverInput) (int64, string, error) {
	u, err := a.userModule.Service.ResolveExternalLogin(ctx, &user.ExternalLoginInput{
		TenantID: in.TenantID, ProviderType: in.ProviderType, ProviderID: in.ProviderID,
		ExternalID: in.ExternalID, Username: in.Username, DisplayName: in.DisplayName,
		Email: in.Email, Phone: in.Phone, Avatar: in.Avatar, Raw: in.Raw,
		AutoCreate: in.AutoCreate, DefaultOrgID: in.DefaultOrgID,
		MaySignIn: func(ctx context.Context, holderID int64) error {
			err := a.gate.check(ctx, in.TenantID, holderID, "", in.ProviderType, "login")
			if err != nil {
				a.gate.logger.Warn("external sign-in: account not created, the reported email or phone belongs to an account that may not sign in",
					zap.Int64("holder_user_id", holderID), zap.String("provider", in.ProviderType))
			}
			return err
		},
	})
	if err != nil {
		return 0, "", translateSeamErr(err)
	}
	if err := a.gate.check(ctx, in.TenantID, u.ID, "", in.ProviderType, "login"); err != nil {
		return 0, "", err
	}
	return u.ID, u.Username, nil
}

// pwdChangeOwed reports whether a user still owes a password change, for the
// two places that must agree on the answer: session.Manager's decider (which
// marks a session at login) and the forced-change gate's stillOwes (which
// re-checks on every request and clears the mark once the debt is settled).
//
// They were two separate answers once, and the gate's half only knew about the
// must_change_pwd column. An expired password therefore marked the session and
// then had the mark cleared by the very next request — the user sailed past a
// gate that believed nothing was owed. Both now call this.
//
// Expiry is computed, never stored: once the password is changed,
// password_changed_at moves and the debt disappears on its own.
func pwdChangeOwed(ctx context.Context, repo *user.Repository, settings *setting.Service, userID int64, logger *zap.Logger) (bool, error) {
	u, err := (*repo).GetByID(ctx, userID)
	if err != nil {
		return false, err
	}
	if u == nil {
		return false, nil
	}
	if u.MustChangePwd {
		return true, nil
	}
	if u.PasswordChangedAt == nil {
		return false, nil
	}
	pol, err := settings.SecurityPolicy(ctx, u.TenantID)
	if err != nil {
		// A policy that cannot be read must not gate anyone: failing closed here
		// would hold every user on the change-password screen of a working
		// deployment over a settings read, and unlike a failed user lookup it
		// says nothing about this particular account.
		logger.Warn("password policy read failed; not gating on expiry",
			zap.Int64("user_id", userID), zap.Error(err))
		return false, nil
	}
	if pol.Password.ExpireDays <= 0 {
		return false, nil
	}
	return time.Now().After(u.PasswordChangedAt.Add(time.Duration(pol.Password.ExpireDays) * 24 * time.Hour)), nil
}

// recordLoginAdapter exposes the local path's login recorder to the EE seam, so
// a federated sign-in lands in the same table — and in the same shape — as a
// password login. Delegating rather than re-mapping is deliberate: two
// independent mappings of the same row are two things to keep in step, and the
// history is only useful to conditional access if both paths agree on it.
//
// Swallows its own failure (RecordAttempt logs): a history row is worth having,
// never worth refusing a sign-in over.
func recordLoginAdapter(rec *userLoginRecorderAdapter) registry.RecordLoginFunc {
	return func(ctx context.Context, in *registry.LoginRecordInput) {
		if in == nil {
			return
		}
		rec.RecordAttempt(ctx, authn.LoginAttempt{
			TenantID:  in.TenantID,
			UserID:    in.UserID,
			Username:  in.Username,
			Success:   in.Success,
			Stage:     in.Stage,
			AuthType:  in.AuthType,
			Reason:    in.Reason,
			IP:        in.IP,
			UserAgent: in.UserAgent,
		})
	}
}

// bindIdentityAdapter maps the neutral EE seam type onto the CE user service.
func bindIdentityAdapter(svc *user.Service) registry.BindIdentityFunc {
	return func(ctx context.Context, in *registry.BindIdentityInput) error {
		err := svc.BindExternalIdentity(ctx, &user.BindIdentityInput{
			TenantID:      in.TenantID,
			UserID:        in.UserID,
			ProviderType:  in.ProviderType,
			ProviderID:    in.ProviderID,
			ExternalID:    in.ExternalID,
			DisplayName:   in.DisplayName,
			Raw:           in.Raw,
			LinkedAtLogin: in.LinkedAtLogin,
		})
		return translateSeamErr(err)
	}
}

// translateSeamErr maps a CE user-domain error onto the registry's stable,
// EE-importable sentinel (see registry.ErrExternalIDTaken's doc comment for
// why this exists) so an EE caller can react to a known identity-rebind
// conflict via errors.Is without ever seeing — or forwarding — the
// underlying message. Anything else passes through unchanged: the EE side
// treats an unrecognized error as opaque and must not put ITS text anywhere
// user-visible either, but that is enforced on the EE side of the seam, not
// here.
func translateSeamErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, user.ErrExternalIDTaken):
		return registry.ErrExternalIDTaken
	case errors.Is(err, user.ErrIdentityAlreadyBound):
		return registry.ErrIdentityAlreadyBound
	case errors.Is(err, user.ErrExternalUserDeleted):
		return registry.ErrExternalUserDeleted
	case errors.Is(err, user.ErrExternalLinkAmbiguous):
		return registry.ErrExternalLinkAmbiguous
	default:
		// The link offer carries the candidate account, so it crosses the seam
		// as a value rather than a bare sentinel. errors.As and not a type
		// assertion: ResolveExternalLogin may wrap it on the way out.
		var link *user.ExternalLinkRequired
		if errors.As(err, &link) {
			return &registry.ExternalLinkRequired{
				UserID:   link.UserID,
				Username: link.Username,
				Email:    link.Email,
			}
		}
		return err
	}
}

type dbTenantResolver struct{ app *bootstrap.App }

func newDBTenantResolver(a *bootstrap.App) *dbTenantResolver { return &dbTenantResolver{app: a} }

func (r *dbTenantResolver) GetTenantCode(ctx context.Context, id int64) (string, error) {
	var code string
	err := r.app.DB.WithContext(ctx).Table("mxid_tenant").Where("id = ? AND deleted_at IS NULL", id).Pluck("code", &code).Error
	return code, err
}

type userMFAVerifierAdapter struct{ userModule *user.Module }

func newUserMFAVerifierAdapter(userModule *user.Module) *userMFAVerifierAdapter {
	return &userMFAVerifierAdapter{userModule: userModule}
}

func (a *userMFAVerifierAdapter) HasVerifiedTOTP(ctx context.Context, userID int64) (bool, error) {
	return a.userModule.Service.HasVerifiedTOTP(ctx, userID)
}

// VerifyTOTP translates the one failure the caller must tell apart from a plain
// wrong code: a code that was correct but already consumed this window (the
// replay guard). "Your code is wrong" is actively misleading there — the user
// typed the right digits — and it is the common case whenever two prompts land
// inside the same 30s step, e.g. finishing enrollment and then being asked to
// step up. authn cannot import the user package, so the sentinel is remapped
// here, at the seam that already exists to keep them apart.
func (a *userMFAVerifierAdapter) VerifyTOTP(ctx context.Context, userID int64, code string) error {
	err := a.userModule.Service.VerifyTOTP(ctx, userID, code)
	if errors.Is(err, user.ErrMFACodeReused) {
		return fmt.Errorf("%w: %w", authn.ErrMFACodeReused, err)
	}
	return err
}

func (a *userMFAVerifierAdapter) ConsumeBackupCode(ctx context.Context, userID int64, code string) error {
	return a.userModule.Service.ConsumeBackupCode(ctx, userID, code)
}

type userLoginRecorderAdapter struct {
	userModule *user.Module
	logger     *zap.Logger
}

func newUserLoginRecorderAdapter(userModule *user.Module, logger *zap.Logger) *userLoginRecorderAdapter {
	return &userLoginRecorderAdapter{userModule: userModule, logger: logger}
}

func (a *userLoginRecorderAdapter) RecordAttempt(ctx context.Context, attempt authn.LoginAttempt) {
	rec := &user.LoginRecord{
		TenantID: attempt.TenantID, Success: attempt.Success,
		Stage: attempt.Stage, AuthType: attempt.AuthType,
	}
	if attempt.UserID != 0 {
		uid := attempt.UserID
		rec.UserID = &uid
	}
	if attempt.Username != "" {
		un := attempt.Username
		rec.Username = &un
	}
	if attempt.Reason != "" {
		r := attempt.Reason
		rec.Reason = &r
	}
	if attempt.IP != "" {
		ip := attempt.IP
		rec.IP = &ip
	}
	if attempt.UserAgent != "" {
		ua := attempt.UserAgent
		rec.UserAgent = &ua
	}
	if err := a.userModule.Service.RecordLogin(ctx, rec); err != nil {
		a.logger.Warn("record login attempt failed", zap.Error(err))
	}
}
