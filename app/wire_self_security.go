package app

import (
	"context"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/internal/bootstrap"
	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/internal/domain/setting"
	"github.com/imkerbos/mxid/internal/gateway/portal"
	"github.com/imkerbos/mxid/pkg/session"
)

// selfSecurityDeps are the collaborators both /security mounts share.
type selfSecurityDeps struct {
	User         portal.UserQuerier
	Session      portal.SessionQuerier
	MFA          portal.MFAQuerier
	Identity     portal.IdentityQuerier
	History      portal.LoginHistoryQuerier
	APITokens    portal.APITokenQuerier
	TenantID     int64
	Limiter      *authn.MFARateLimiter
	StepUpWindow func() time.Duration
	Engine       *authn.Engine
	// MFARequired is the MFA policy for one user, with its error kept.
	MFARequired func(ctx context.Context, tenantID, userID int64) (bool, error)
}

// selfGates are one surface's step-up checks, shared with the passkey routes
// mounted on it.
type selfGates struct {
	StepUpFresh func(*gin.Context) bool
	LoginProof  func(*gin.Context) bool
}

// mountSelfSecurity mounts the self-service /security routes on the portal and
// the console, and returns each surface's step-up checks by session
// namespace, for the passkey routes mounted on the same surfaces. Kept out of
// run.go so a test can drive the real wiring.
func mountSelfSecurity(a *bootstrap.App, d selfSecurityDeps) map[string]selfGates {
	gates := make(map[string]selfGates, 2)
	for _, m := range []struct {
		group *gin.RouterGroup
		ns    string
	}{
		{a.PortalGroup, session.NamespacePortal},
		{a.ConsoleGroup, session.NamespaceConsole},
	} {
		h := portal.NewSecurityHandler(
			m.ns, d.User, d.Session, d.MFA, d.Identity,
			d.History, d.APITokens, d.TenantID, d.Limiter, a.EventBus,
		)
		h.SetStepUpWindowProvider(d.StepUpWindow)
		// Both copies key their second-factor demands on the engine's HasMFA, so
		// a passkey-only account is gated here exactly as at login and step-up.
		h.SetHasMFA(d.Engine.HasMFA)
		// First-factor enrolment asks a factor-less account for its password
		// first; the fail-closed lookup decides whether it has one.
		h.SetHasLocalPassword(d.Engine.LocalPasswordStatus)
		h.SetMFARequired(d.MFARequired)
		portal.RegisterSecurityRoutes(m.group, h)
		gates[m.ns] = selfGates{StepUpFresh: h.StepUpFresh, LoginProof: h.LoginProofForEnrolment}
	}
	return gates
}

// mfaRequiredByPolicy reports whether the MFA policy obliges a user to hold a
// factor: everyone, or users with any console permission. The lookup errors are
// returned, so each caller picks its own safe reading.
func mfaRequiredByPolicy(
	policy func(ctx context.Context, tenantID int64) (setting.MFAPolicy, error),
	permissions func(ctx context.Context, tenantID, userID int64) (int, error),
) func(ctx context.Context, tenantID, userID int64) (bool, error) {
	return func(ctx context.Context, tenantID, userID int64) (bool, error) {
		pol, err := policy(ctx, tenantID)
		if err != nil {
			return false, err
		}
		switch pol.Mode {
		case setting.MFAModeAll:
			return true, nil
		case setting.MFAModeAdminOnly:
			n, err := permissions(ctx, tenantID, userID)
			return err == nil && n > 0, err
		default:
			return false, nil
		}
	}
}

// federatedMFARequired decides whether a federated login is parked for a second
// factor: the MFA policy applies to the user and they hold one. A user without
// a factor is not parked; the enrolment gate catches them at session creation.
// A failed factor lookup parks the login: reading it as "no factor" would let
// it skip the second factor the account may well have.
func federatedMFARequired(
	policyRequires func(ctx context.Context, tenantID, userID int64) bool,
	hasMFA func(ctx context.Context, userID int64) (bool, error),
) func(ctx context.Context, tenantID, userID int64) bool {
	return func(ctx context.Context, tenantID, userID int64) bool {
		if !policyRequires(ctx, tenantID, userID) {
			return false
		}
		has, err := hasMFA(ctx, userID)
		return err != nil || has
	}
}
