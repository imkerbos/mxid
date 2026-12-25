// Package settings provides console admin endpoints for the runtime
// settings store (mxid_setting). Each category has a typed GET/PUT pair;
// the underlying setting.Service handles AES encryption + caching.
//
// Tenant scoping: super_admin can pass `?global=true` to read/write the
// tenant_id=0 row (system-wide defaults). Otherwise reads/writes go
// against the caller's session tenant.
package settings

import (
	"context"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/microcosm-cc/bluemonday"
	"github.com/redis/go-redis/v9"

	"github.com/imkerbos/mxid/internal/domain/platformconfig"
	"github.com/imkerbos/mxid/internal/domain/setting"
	"github.com/imkerbos/mxid/internal/middleware"
	"github.com/imkerbos/mxid/pkg/authz"
	"github.com/imkerbos/mxid/pkg/ee/license"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/mailer"
	"github.com/imkerbos/mxid/pkg/response"
	"github.com/imkerbos/mxid/pkg/tenantctx"
	"github.com/imkerbos/mxid/pkg/urlswap"
)

// licenseReloadChannel mirrors app.licenseReloadChannel ("license:reload").
// Duplicated (not imported) because internal/gateway/console/settings can't
// import package app without an import cycle; app owns the subscriber side
// (startLicenseReloadSubscriber), this handler only publishes.
const licenseReloadChannel = "license:reload"

type Handler struct {
	service    *setting.Service
	platform   *platformconfig.Service
	mailer     *mailer.Mailer
	defaultTID int64
	rdb        *redis.Client
	// releaseMode refuses settings that are only safe in development.
	releaseMode bool
	// passkeyRPID validates MFAPolicy.PasskeyRPID against the effective portal
	// host. nil rejects any non-empty value (fail closed).
	passkeyRPID func(ctx context.Context, rpID string) error
	// passkeyPortal re-validates the stored passkey_rp_id against a portal
	// URL about to be saved. nil = passkeys not wired, nothing to re-check.
	passkeyPortal func(ctx context.Context, portalURL string) error
}

// SetPasskeyPortalValidator wires the check that a new portal URL still fits
// the stored passkey_rp_id override. It returns an error wrapping
// passkey.ErrRPIDInvalid when it does not.
func (h *Handler) SetPasskeyPortalValidator(f func(ctx context.Context, portalURL string) error) {
	h.passkeyPortal = f
}

// SetPasskeyRPIDValidator wires the passkey relying-party ID check. Injected
// because the effective portal URL also depends on boot config the settings
// gateway does not hold.
func (h *Handler) SetPasskeyRPIDValidator(f func(ctx context.Context, rpID string) error) {
	h.passkeyRPID = f
}

// SetReleaseMode tells the handler it runs in a production deployment.
func (h *Handler) SetReleaseMode(release bool) { h.releaseMode = release }

func NewHandler(svc *setting.Service, platform *platformconfig.Service, mailer *mailer.Mailer, defaultTID int64, rdb *redis.Client) *Handler {
	return &Handler{service: svc, platform: platform, mailer: mailer, defaultTID: defaultTID, rdb: rdb}
}

func (h *Handler) Register(rg *gin.RouterGroup) {
	// settings.manage gates the whole group — reads expose secrets (SMTP, etc)
	// and writes tamper security-critical config. Previously ungated (behind
	// only AuthMiddleware), so any authenticated console user could repoint
	// SMTP, weaken MFA, or downgrade the license. globalGuard additionally
	// requires super_admin whenever ?global=true targets the system-wide
	// (tenant_id=0) row.
	g := rg.Group("/settings", authz.Require("settings.manage", nil), h.globalGuard())
	{
		// One endpoint per setting category. Plain category name in the URL
		// instead of generic /settings?key=... because each category has a
		// different shape — typed body validation only works if the path
		// dispatches to the right handler.
		g.GET("/mail/smtp", h.getMailSMTP)
		g.PUT("/mail/smtp", h.putMailSMTP)
		g.POST("/mail/smtp/test", h.testMailSMTP)

		g.GET("/mail/templates", h.getMailTemplates)
		g.PUT("/mail/templates", h.putMailTemplates)

		g.GET("/security", h.getSecurity)
		g.PUT("/security", h.putSecurity)

		g.GET("/branding", h.getBranding)
		// Branding write is an EE feature; CE reads defaults but can't change them.
		g.PUT("/branding", middleware.RequireFeature(license.FeatureBranding), h.putBranding)

		g.GET("/login-methods", h.getLoginMethods)
		g.PUT("/login-methods", h.putLoginMethods)

		g.GET("/protocol-defaults", h.getProtocolDefaults)
		g.PUT("/protocol-defaults", h.putProtocolDefaults)

		g.GET("/sms", h.getSMS)
		g.PUT("/sms", h.putSMS)

		g.GET("/audit-policy", h.getAuditPolicy)
		g.PUT("/audit-policy", h.putAuditPolicy)

		g.GET("/offboarding-webhook", h.getOffboardingWebhook)
		g.PUT("/offboarding-webhook", h.putOffboardingWebhook)

		g.GET("/mfa", h.getMFA)
		g.PUT("/mfa", h.putMFA)

		g.GET("/conditional-access", h.getConditionalAccess)
		// Conditional access is an EE feature; CE reads defaults but can't change them.
		g.PUT("/conditional-access", middleware.RequireFeature(license.FeatureConditionalAccess), h.putConditionalAccess)

		g.GET("/localization", h.getLocalization)
		g.PUT("/localization", h.putLocalization)

		g.GET("/license", h.getLicense)
		// License + external URLs are platform-global (not tenant-scoped):
		// a license change flips features for the whole install. Restrict the
		// writes to super_admin, not merely settings.manage.
		g.PUT("/license", h.superAdminOnly(), h.putLicense)
		g.DELETE("/license", h.superAdminOnly(), h.deleteLicense)

		g.GET("/external-urls", h.getExternalURLs)
		g.PUT("/external-urls", h.superAdminOnly(), h.putExternalURLs)
	}
}

// tenantID resolves the effective tenant for the setting:
//   - `?global=true` query param  → 0 (system default), super_admin only
//   - otherwise                   → session tenant
//
// Settings are mostly global today; per-tenant overrides are a future
// feature, but the schema already supports them.
func (h *Handler) tenantID(c *gin.Context) int64 {
	if c.Query("global") == "true" {
		return 0
	}
	return tenantctx.FromContext(c, h.defaultTID)
}

// isSuperAdmin reports whether the caller holds the domain wildcard ("*"),
// i.e. is a super_admin (see pkg/authz). Mirrors middleware.TenantContext.
func (h *Handler) isSuperAdmin(c *gin.Context) bool {
	svc := authz.FromContext(c)
	if svc == nil {
		return false
	}
	uid, _ := c.Get("user_id")
	uidI, _ := uid.(int64)
	stid, _ := c.Get("session_tenant_id")
	stidI, _ := stid.(int64)
	ok, err := svc.Check(c.Request.Context(), stidI, uidI, "*", nil)
	return err == nil && ok
}

// globalGuard blocks a non-super_admin from targeting the system-wide
// (tenant_id=0) settings row via ?global=true. Without it, any settings.manage
// holder in one tenant could rewrite the platform defaults.
func (h *Handler) globalGuard() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Query("global") == "true" && !h.isSuperAdmin(c) {
			response.Forbidden(c, errcode.NumForbidden, "global settings require super_admin")
			c.Abort()
			return
		}
		c.Next()
	}
}

// superAdminOnly restricts a route to super_admin (platform-global writes).
func (h *Handler) superAdminOnly() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !h.isSuperAdmin(c) {
			response.Forbidden(c, errcode.NumForbidden, "requires super_admin")
			c.Abort()
			return
		}
		c.Next()
	}
}

func (h *Handler) userID(c *gin.Context) *int64 {
	if v, ok := c.Get("user_id"); ok {
		if id, ok := v.(int64); ok {
			return &id
		}
	}
	return nil
}

/* ──────────────── Mail SMTP ──────────────── */

func (h *Handler) getMailSMTP(c *gin.Context) {
	cfg, err := h.service.MailSMTP(c.Request.Context(), h.tenantID(c))
	if err != nil {
		response.InternalError(c, "", err)
		return
	}
	// Don't leak password to UI; surface a sentinel so admin can tell
	// whether one is set.
	hadPwd := cfg.Password != ""
	cfg.Password = ""
	response.OK(c, gin.H{"config": cfg, "password_set": hadPwd})
}

func (h *Handler) putMailSMTP(c *gin.Context) {
	var body setting.MailSMTP
	if err := c.ShouldBindJSON(&body); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}
	// Empty password in PUT → preserve the existing one (admin didn't
	// change it). Otherwise replace.
	if body.Password == "" {
		existing, _ := h.service.MailSMTP(c.Request.Context(), h.tenantID(c))
		body.Password = existing.Password
	}
	if err := h.service.Set(c.Request.Context(), setting.KeyMailSMTP, h.tenantID(c), body, h.userID(c)); err != nil {
		response.InternalError(c, "", err)
		return
	}
	response.OK(c, gin.H{"saved": true})
}

func (h *Handler) testMailSMTP(c *gin.Context) {
	var body struct {
		To string `json:"to" binding:"required,email"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}
	err := h.mailer.Send(c.Request.Context(), h.tenantID(c), []string{body.To},
		"[MXID] SMTP 测试邮件",
		`<p>这是一封测试邮件 — 如果您收到，说明 MXID SMTP 配置成功。</p>`)
	if err != nil {
		response.BadRequest(c, errcode.NumInvalidInput, err.Error())
		return
	}
	response.OK(c, gin.H{"sent": true})
}

/* ──────────────── Generic get/put helper ──────────────── */

func (h *Handler) genericGet(c *gin.Context, key string, defaultVal any) {
	if err := h.service.Get(c.Request.Context(), key, h.tenantID(c), defaultVal); err != nil && err != setting.ErrNotFound {
		response.InternalError(c, "", err)
		return
	}
	response.OK(c, defaultVal)
}

func (h *Handler) genericPut(c *gin.Context, key string, body any) {
	if err := c.ShouldBindJSON(body); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}
	if err := h.service.Set(c.Request.Context(), key, h.tenantID(c), body, h.userID(c)); err != nil {
		response.InternalError(c, "", err)
		return
	}
	response.OK(c, gin.H{"saved": true})
}

/* ──────────────── Per-category thin wrappers ──────────────── */

func (h *Handler) getMailTemplates(c *gin.Context) {
	v := setting.DefaultMailTemplates()
	h.genericGet(c, setting.KeyMailTemplates, &v)
}
func (h *Handler) putMailTemplates(c *gin.Context) {
	var v setting.MailTemplates
	h.genericPut(c, setting.KeyMailTemplates, &v)
}

func (h *Handler) getSecurity(c *gin.Context) {
	v := setting.DefaultSecurityPolicy()
	h.genericGet(c, setting.KeySecurityPolicy, &v)
}

// putSecurity validates before saving: the remember-me duration sets how long
// a remembered session lives server-side, so it is bounded.
func (h *Handler) putSecurity(c *gin.Context) {
	var v setting.SecurityPolicy
	if err := c.ShouldBindJSON(&v); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}
	if err := h.service.ValidateSecurityPolicy(v); err != nil {
		response.BadRequest(c, errcode.NumInvalidInput, err.Error())
		return
	}
	if err := h.service.Set(c.Request.Context(), setting.KeySecurityPolicy, h.tenantID(c), &v, h.userID(c)); err != nil {
		response.InternalError(c, "", err)
		return
	}
	response.OK(c, gin.H{"saved": true})
}

func (h *Handler) getBranding(c *gin.Context) {
	v := setting.DefaultBranding()
	h.genericGet(c, setting.KeyBranding, &v)
}

// brandingSanitizer strips scripts/event-handlers/javascript: URIs from the
// admin-authored login_footer_html, which the login pages render with
// dangerouslySetInnerHTML on the PRE-AUTH page — raw HTML would be stored XSS
// executing in every visitor's browser (including a super_admin logging in).
var brandingSanitizer = bluemonday.UGCPolicy()

func (h *Handler) putBranding(c *gin.Context) {
	var v setting.Branding
	if err := c.ShouldBindJSON(&v); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}
	v.LoginFooterHTML = brandingSanitizer.Sanitize(v.LoginFooterHTML)
	if err := h.service.Set(c.Request.Context(), setting.KeyBranding, h.tenantID(c), &v, h.userID(c)); err != nil {
		response.InternalError(c, "", err)
		return
	}
	response.OK(c, gin.H{"saved": true})
}

func (h *Handler) getLoginMethods(c *gin.Context) {
	v := setting.DefaultLoginMethods()
	h.genericGet(c, setting.KeyLoginMethods, &v)
}
func (h *Handler) putLoginMethods(c *gin.Context) {
	var v setting.LoginMethods
	h.genericPut(c, setting.KeyLoginMethods, &v)
}

func (h *Handler) getProtocolDefaults(c *gin.Context) {
	v := setting.DefaultProtocolDefaults()
	h.genericGet(c, setting.KeyProtocolDefault, &v)
}
func (h *Handler) putProtocolDefaults(c *gin.Context) {
	var v setting.ProtocolDefaults
	h.genericPut(c, setting.KeyProtocolDefault, &v)
}

func (h *Handler) getSMS(c *gin.Context) {
	v := setting.DefaultSMS()
	if err := h.service.Get(c.Request.Context(), setting.KeySMS, h.tenantID(c), &v); err != nil && err != setting.ErrNotFound {
		response.InternalError(c, "", err)
		return
	}
	hadSecret := v.Secret != ""
	v.Secret = ""
	response.OK(c, gin.H{"config": v, "secret_set": hadSecret})
}
func (h *Handler) putSMS(c *gin.Context) {
	var v setting.SMS
	if err := c.ShouldBindJSON(&v); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}
	if v.Secret == "" {
		existing := setting.DefaultSMS()
		_ = h.service.Get(c.Request.Context(), setting.KeySMS, h.tenantID(c), &existing)
		v.Secret = existing.Secret
	}
	if err := h.service.Set(c.Request.Context(), setting.KeySMS, h.tenantID(c), v, h.userID(c)); err != nil {
		response.InternalError(c, "", err)
		return
	}
	response.OK(c, gin.H{"saved": true})
}

func (h *Handler) getAuditPolicy(c *gin.Context) {
	v := setting.DefaultAuditPolicy()
	h.genericGet(c, setting.KeyAuditPolicy, &v)
}

// putAuditPolicy is the one settings write that does not go straight through
// genericPut: shortening audit retention destroys evidence, so the deployment
// gets to set a floor beneath which an administrator cannot go. The refusal
// names the floor — a bare "invalid value" would leave them guessing.
func (h *Handler) putAuditPolicy(c *gin.Context) {
	var v setting.AuditPolicy
	if err := c.ShouldBindJSON(&v); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}
	if err := h.service.ValidateAuditPolicy(v); err != nil {
		response.BadRequest(c, errcode.NumInvalidInput, err.Error())
		return
	}
	if err := h.service.Set(c.Request.Context(), setting.KeyAuditPolicy, h.tenantID(c), &v, h.userID(c)); err != nil {
		response.InternalError(c, "", err)
		return
	}
	response.OK(c, gin.H{"saved": true})
}

func (h *Handler) getOffboardingWebhook(c *gin.Context) {
	v := setting.DefaultOffboardingWebhook()
	if err := h.service.Get(c.Request.Context(), setting.KeyOffboardingWebhook, h.tenantID(c), &v); err != nil && err != setting.ErrNotFound {
		response.InternalError(c, "", err)
		return
	}
	hadSecret := v.Secret != ""
	v.Secret = "" // never echo the signing secret back
	response.OK(c, gin.H{"config": v, "secret_set": hadSecret})
}

func (h *Handler) putOffboardingWebhook(c *gin.Context) {
	var v setting.OffboardingWebhook
	if err := c.ShouldBindJSON(&v); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}
	if v.Enabled {
		if u, err := url.Parse(v.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			response.BadRequest(c, errcode.NumBadRequest, "invalid webhook url")
			return
		}
	}
	// Blank secret on save = keep the existing one (the UI never echoes it back).
	if v.Secret == "" {
		existing := setting.DefaultOffboardingWebhook()
		_ = h.service.Get(c.Request.Context(), setting.KeyOffboardingWebhook, h.tenantID(c), &existing)
		v.Secret = existing.Secret
	}
	if err := h.service.Set(c.Request.Context(), setting.KeyOffboardingWebhook, h.tenantID(c), v, h.userID(c)); err != nil {
		response.InternalError(c, "", err)
		return
	}
	response.OK(c, gin.H{"saved": true})
}

func (h *Handler) getMFA(c *gin.Context) {
	v := setting.DefaultMFAPolicy()
	h.genericGet(c, setting.KeyMFAPolicy, &v)
}
func (h *Handler) putMFA(c *gin.Context) {
	// The outer field shadows the embedded one, so that a request without
	// passkey_rp_id can be told from one that clears it.
	var req struct {
		setting.MFAPolicy
		PasskeyRPID *string `json:"passkey_rp_id"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}
	v := req.MFAPolicy
	switch v.Mode {
	case setting.MFAModeOff, setting.MFAModeAdminOnly, setting.MFAModeAll:
	default:
		response.BadRequest(c, errcode.NumBadRequest, "invalid mfa mode")
		return
	}
	if v.StepUpWindowSeconds < 0 {
		v.StepUpWindowSeconds = 0
	}
	if req.PasskeyRPID == nil {
		// Clearing it invalidates every registered passkey, so a client that does
		// not know the field must not do that by leaving it out.
		stored, err := h.service.MFAPolicy(c.Request.Context(), h.tenantID(c))
		if err != nil {
			response.InternalError(c, "", err)
			return
		}
		v.PasskeyRPID = stored.PasskeyRPID
	} else if v.PasskeyRPID = strings.TrimSpace(*req.PasskeyRPID); v.PasskeyRPID != "" {
		if h.passkeyRPID == nil || h.passkeyRPID(c.Request.Context(), v.PasskeyRPID) != nil {
			response.BadRequest(c, errcode.NumPasskeyRPIDInvalid, "invalid passkey relying party id")
			return
		}
	}
	if err := h.service.Set(c.Request.Context(), setting.KeyMFAPolicy, h.tenantID(c), &v, h.userID(c)); err != nil {
		response.InternalError(c, "", err)
		return
	}
	response.OK(c, gin.H{"saved": true})
}

func (h *Handler) getConditionalAccess(c *gin.Context) {
	v := setting.DefaultConditionalAccess()
	h.genericGet(c, setting.KeyConditionalAccess, &v)
}
func (h *Handler) putConditionalAccess(c *gin.Context) {
	var v setting.ConditionalAccess
	if err := c.ShouldBindJSON(&v); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}
	if v.ImpossibleTravelWindowMinutes < 0 {
		v.ImpossibleTravelWindowMinutes = 0
	}
	if err := h.service.Set(c.Request.Context(), setting.KeyConditionalAccess, h.tenantID(c), &v, h.userID(c)); err != nil {
		response.InternalError(c, "", err)
		return
	}
	response.OK(c, gin.H{"saved": true})
}

func (h *Handler) getLocalization(c *gin.Context) {
	v := setting.DefaultLocalization()
	h.genericGet(c, setting.KeyLocalization, &v)
}
func (h *Handler) putLocalization(c *gin.Context) {
	var v setting.Localization
	h.genericPut(c, setting.KeyLocalization, &v)
}

func (h *Handler) getLicense(c *gin.Context) {
	v := setting.DefaultLicense()
	if err := h.platform.Get(c.Request.Context(), platformconfig.KeyLicense, &v); err != nil && err != platformconfig.ErrNotFound {
		response.InternalError(c, "", err)
		return
	}
	// Never leak the signed token back to the UI — it's a secret (anyone who
	// copies it can activate elsewhere). Surface only whether one is set; the
	// edition/customer/expiry are non-secret derived fields.
	v.KeySet = v.Key != ""
	v.Key = ""
	v.InstallID = license.InstallFingerprint()
	// Countdown and grace come from the live Manager, not the stored row: the
	// row is written once at save, and these change every day.
	cur := license.Current()
	v.Kind = cur.Kind()
	v.InGrace = cur.InGrace()
	if days, ok := cur.DaysLeft(); ok {
		v.DaysLeft = &days
	}
	if end := cur.GraceEndsAt(); !end.IsZero() {
		v.GraceEndsAt = end.Format("2006-01-02")
	}
	response.OK(c, v)
}

// putLicense accepts ONLY the signed token (key). Edition / customer / expiry /
// limits are DERIVED from the verified token — never trusted from the client —
// and the active license is hot-reloaded so gates flip without a restart. The
// old admin-editable enable_enterprise / max_* inputs are gone: an operator can
// no longer self-grant EE by editing fields.
func (h *Handler) putLicense(c *gin.Context) {
	var body struct {
		Key string `json:"key"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}
	key := strings.TrimSpace(body.Key)
	submitted := key != ""
	if !submitted {
		// Empty submit = keep the existing license (the UI never echoes the
		// token back, so a blank field means "unchanged", not "deactivate").
		// Removing a license is the explicit DELETE below.
		// A failed read must stop here: carrying on with an empty key would
		// write an empty license over the stored one and drop the install to CE.
		existing := setting.DefaultLicense()
		if err := h.platform.Get(c.Request.Context(), platformconfig.KeyLicense, &existing); err != nil && err != platformconfig.ErrNotFound {
			response.InternalError(c, "", err)
			return
		}
		key = existing.Key
	}
	mgr := license.Load(key, time.Now())
	// A submitted token that does not verify is refused, and the stored license
	// is left alone. This used to save it anyway: one bad paste replaced a
	// working license, dropped the install to CE, and the good token was gone
	// (the API never returns it, so it could not be pasted back).
	if submitted && !mgr.IsEE() {
		num, msg := licenseRejection(mgr.State())
		response.BadRequest(c, num, msg)
		return
	}

	derived := setting.License{
		Key:          key,
		RegisteredTo: mgr.Customer(),
		MaxUsers:     mgr.MaxUsers(),
	}
	if exp := mgr.ExpiresAt(); !exp.IsZero() {
		derived.ExpiresAt = exp.Format("2006-01-02")
	}
	if err := h.platform.Set(c.Request.Context(), platformconfig.KeyLicense, derived); err != nil {
		response.InternalError(c, "", err)
		return
	}
	license.SetCurrent(mgr)

	// Cross-pod reload: license.SetCurrent above only updates THIS pod's
	// process-global pointer. Broadcast so every other replica re-reads
	// platform config and converges on the same edition without a restart
	// (app.startLicenseReloadSubscriber). Best-effort: this pod is already
	// correct even if the publish fails, so we don't fail the request over
	// it — peers just pick up the change on their next restart instead.
	if h.rdb != nil {
		_ = h.rdb.Publish(c.Request.Context(), licenseReloadChannel, "1").Err()
	}

	errStr := ""
	if e := mgr.LoadErr(); e != nil {
		errStr = e.Error()
	}
	response.OK(c, gin.H{
		"edition":  string(mgr.Edition()),
		"valid":    mgr.IsEE(),
		"customer": mgr.Customer(),
		"features": mgr.EnabledFeatures(),
		"error":    errStr,
	})
}

// licenseRejection maps a failed license state to its error code. The message
// is a fixed string per state (the SPA localizes by code); the verifier's own
// error text is not passed through.
func licenseRejection(state string) (num int, msg string) {
	switch state {
	case "expired":
		return errcode.NumLicenseExpired, "license has expired"
	case "mismatch":
		return errcode.NumLicenseMismatch, "license was issued for a different installation"
	default:
		return errcode.NumLicenseInvalid, "not a valid license"
	}
}

// deleteLicense removes the stored license and returns the install to CE. It
// is the only way to deactivate: a blank PUT means "unchanged", and an invalid
// token is refused rather than stored.
func (h *Handler) deleteLicense(c *gin.Context) {
	if err := h.platform.Set(c.Request.Context(), platformconfig.KeyLicense, setting.DefaultLicense()); err != nil {
		response.InternalError(c, "", err)
		return
	}
	license.SetCurrent(license.CE())
	// Same best-effort fan-out as putLicense, so other replicas drop to CE too.
	if h.rdb != nil {
		_ = h.rdb.Publish(c.Request.Context(), licenseReloadChannel, "1").Err()
	}
	response.OK(c, gin.H{"removed": true})
}

func (h *Handler) getExternalURLs(c *gin.Context) {
	v := setting.DefaultExternalURLs()
	h.genericGet(c, setting.KeyExternalURLs, &v)
}

// putExternalURLs refuses a portal URL the stored passkey_rp_id override no
// longer fits (the override must be the portal host or a parent of it). Saved
// anyway, every ceremony would refuse at once, and the MFA settings form would
// reject its own stored value on the next save.
func (h *Handler) putExternalURLs(c *gin.Context) {
	var v setting.ExternalURLs
	if err := c.ShouldBindJSON(&v); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}
	// Same rule as the boot checks. Empty clears the override.
	if h.releaseMode {
		for _, u := range []struct{ field, value string }{
			{"issuer_url", v.IssuerURL}, {"portal_url", v.PortalURL}, {"console_url", v.ConsoleURL},
		} {
			if u.value != "" && !urlswap.AllowedInRelease(u.value) {
				response.BadRequest(c, errcode.NumInvalidInput,
					u.field+" must be an absolute http(s) URL and not localhost in release mode")
				return
			}
		}
	}
	if h.passkeyPortal != nil {
		if err := h.passkeyPortal(c.Request.Context(), v.PortalURL); err != nil {
			if code, ok := errcode.Lookup(err); ok && code.Num == errcode.NumPasskeyRPIDInvalid {
				response.BadRequest(c, errcode.NumPasskeyRPIDInvalid,
					"the passkey relying party id no longer fits this portal url; clear or change it in the MFA settings first")
				return
			}
			response.InternalError(c, "", err)
			return
		}
	}
	if err := h.service.Set(c.Request.Context(), setting.KeyExternalURLs, h.tenantID(c), &v, h.userID(c)); err != nil {
		response.InternalError(c, "", err)
		return
	}
	response.OK(c, gin.H{"saved": true})
}
