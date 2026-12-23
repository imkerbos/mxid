package app

import (
	"context"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/imkerbos/mxid/internal/bootstrap"
	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/internal/domain/passkey"
	"github.com/imkerbos/mxid/internal/domain/setting"
	"github.com/imkerbos/mxid/internal/domain/user"
	"github.com/imkerbos/mxid/internal/gateway/console/settings"
	"github.com/imkerbos/mxid/pkg/session"
	"github.com/imkerbos/mxid/pkg/tenantscope"
)

// wirePasskeys builds the passkey (WebAuthn) domain and mounts its routes.
// Kept out of run.go, which only calls it. Passkeys ship ungated in CE.
func wirePasskeys(
	a *bootstrap.App,
	settingService *setting.Service,
	settingsHandler *settings.Handler,
	userModule *user.Module,
	engine *authn.Engine,
	clearOtherStepUps func(ctx context.Context, userID int64, keepSessionID string),
	gates map[string]selfGates,
) {
	tenantID := a.Config.Tenant.DefaultID
	// Effective URLs: the runtime setting, else boot config. A settings read
	// error yields "" so the RP does not resolve (fail closed) rather than
	// silently falling back to a boot URL the admin may have overridden.
	urls := func(ctx context.Context) (portal, console string) {
		ctx = tenantscope.WithTenant(ctx, tenantID)
		v, err := settingService.ExternalURLs(ctx, tenantID)
		if err != nil {
			a.Logger.Warn("passkey: external URL settings read failed", zap.Error(err))
			return "", ""
		}
		portal = firstNonEmptyURL(v.PortalURL, a.Config.Server.PortalURL)
		console = firstNonEmptyURL(v.ConsoleURL, a.Config.Server.ConsoleURL, portal)
		return portal, console
	}
	rp := passkey.RPSource{
		PortalURL:  func(ctx context.Context) string { p, _ := urls(ctx); return p },
		ConsoleURL: func(ctx context.Context) string { _, c := urls(ctx); return c },
		Override: func(ctx context.Context) string {
			p, err := settingService.MFAPolicy(tenantscope.WithTenant(ctx, tenantID), tenantID)
			if err != nil {
				// An unreadable override must not quietly fall back to the
				// portal host; a value that cannot validate makes Resolve refuse.
				return "\x00"
			}
			return p.PasskeyRPID
		},
	}

	svc := passkey.NewService(passkeyServiceDeps(a, userModule, rp))
	engine.SetPasskeyVerifier(svc.AuthnVerifier())
	// A passkey-only account's step-up prompt offers a backup code only when
	// there is one.
	engine.SetBackupCodeCounter(userModule.Service.CountBackupCodes)
	// TOTP removal keeps the backup codes while a passkey remains, and the user
	// list counts a passkey as MFA.
	userModule.Service.SetPasskeyLookups(svc.Has, svc.UsersWithPasskeys)

	for _, m := range []struct {
		group *gin.RouterGroup
		ns    string
	}{
		{a.PortalGroup, session.NamespacePortal},
		{a.ConsoleGroup, session.NamespaceConsole},
	} {
		passkey.NewSelfHandler(svc, passkeySelfDeps(a, m.ns, engine, clearOtherStepUps, gates)).Register(m.group)
	}
	// The admin factor and password routes, aimed at the caller's own account, ask
	// for the proof the console's self-service routes ask for.
	selfFresh := gates[session.NamespaceConsole].StepUpFresh
	passkey.NewAdminHandler(svc, a.EventBus, selfFresh).Register(a.ConsoleGroup)
	userModule.Handler.SetSelfStepUpFresh(selfFresh)

	settingsHandler.SetPasskeyRPIDValidator(func(ctx context.Context, rpID string) error {
		portal, _ := urls(ctx)
		return passkey.ValidateRPIDOverride(rpID, passkey.PortalHost(portal))
	})
	// Saving the external URLs re-checks the stored override against the portal
	// URL being saved (falling back to boot config, as urls does).
	settingsHandler.SetPasskeyPortalValidator(func(ctx context.Context, portalURL string) error {
		p, err := settingService.MFAPolicy(tenantscope.WithTenant(ctx, tenantID), tenantID)
		if err != nil {
			return err
		}
		return passkeyRPIDFitsPortal(p.PasskeyRPID, portalURL, a.Config.Server.PortalURL)
	})
}

// passkeyServiceDeps ties the passkey domain to the user domain. Separate from
// wirePasskeys so a test can drive the hooks as they are wired.
func passkeyServiceDeps(a *bootstrap.App, userModule *user.Module, rp passkey.RPSource) passkey.Deps {
	return passkey.Deps{
		Repo:  passkey.NewGormRepository(a.DB),
		Redis: a.Redis,
		IDGen: a.IDGen.Generate,
		RP:    rp,
		User: func(ctx context.Context, userID int64) (string, string, error) {
			u, err := userModule.Repo.GetByID(ctx, userID)
			if err != nil {
				return "", "", err
			}
			display := u.Username
			if u.DisplayName != nil && *u.DisplayName != "" {
				display = *u.DisplayName
			}
			return u.Username, display, nil
		},
		// A new passkey voids a pending TOTP enrollment, and a first factor voids
		// backup codes minted before there was one.
		BeforeRegister: userModule.Service.PrepareFactorEnrolment,
		// Removing the last passkey of a user without TOTP leaves no factor, so
		// the backup codes go too — the same end state DeleteMFA reaches for TOTP.
		AfterLastRemoved: func(ctx context.Context, userID int64) error {
			has, err := userModule.Service.HasVerifiedTOTP(ctx, userID)
			if err != nil {
				return err
			}
			if has {
				return nil
			}
			return userModule.Service.DeleteBackupCodes(ctx, userID)
		},
		Logger: a.Logger,
		Now:    time.Now,
	}
}

// passkeySelfDeps are the gates of the self-service passkey routes in one
// session namespace.
func passkeySelfDeps(
	a *bootstrap.App,
	ns string,
	engine *authn.Engine,
	clearOtherStepUps func(ctx context.Context, userID int64, keepSessionID string),
	gates map[string]selfGates,
) passkey.SelfDeps {
	return passkey.SelfDeps{
		Namespace: ns,
		HasMFA:    engine.HasMFA,
		// The same freshness rule the other self-service writes on this
		// surface use (change password, backup codes, TOTP enrolment).
		StepUpFresh:       gates[ns].StepUpFresh,
		LoginProof:        gates[ns].LoginProof,
		HasLocalPassword:  engine.LocalPasswordStatus,
		ClearOtherStepUps: clearOtherStepUps,
		Bus:               a.EventBus,
	}
}

// passkeyRPIDFitsPortal reports whether a stored passkey_rp_id override still
// fits the portal URL about to be saved (an empty setting falls back to the
// boot URL, exactly as the relying party resolves it). No override always fits.
func passkeyRPIDFitsPortal(override, portalURL, bootPortalURL string) error {
	if override == "" {
		return nil
	}
	return passkey.ValidateRPIDOverride(override, passkey.PortalHost(firstNonEmptyURL(portalURL, bootPortalURL)))
}

func firstNonEmptyURL(vs ...string) string {
	for _, v := range vs {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
