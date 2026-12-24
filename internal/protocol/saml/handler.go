package saml

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	crewjam "github.com/crewjam/saml"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/imkerbos/mxid/internal/protocol/logoutconfirm"
	"github.com/imkerbos/mxid/internal/protocol/resolver"
	"github.com/imkerbos/mxid/pkg/dberr"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/response"
	"github.com/imkerbos/mxid/pkg/ssoflow"
	"github.com/imkerbos/mxid/pkg/tenantscope"
	"github.com/imkerbos/mxid/pkg/urlswap"
	"go.uber.org/zap"
)

// AppRoleResolver returns the values a user's effective app roles put into the
// role attribute, ordered with JIT (time-bound) elevations first: each role's
// saml_value where set, else its code — see approle.Service.ResolveSAMLValues.
type AppRoleResolver interface {
	ResolveAppRoleSAMLValues(ctx context.Context, userID, appID, tenantID int64) ([]string, error)
}

// AccessChecker reports whether a user may access an app under its access
// policy (public/user/group/org/role allow+deny rules). Same contract as the
// OIDC bridge's checker; reason is a machine token for the "no access" page.
// Injected by Register; a nil checker means the policy is NOT enforced.
type AccessChecker interface {
	CheckAppAccess(ctx context.Context, userID, appID, tenantID int64) (allowed bool, reason string, err error)
}

// Handler serves SAML protocol endpoints.
type Handler struct {
	issuer      string
	portalURL   string
	urlProvider urlswap.Provider
	appRes      resolver.AppResolver
	idRes       resolver.IdentityResolver
	sessRes     resolver.SessionResolver
	tenantRes   resolver.TenantResolver
	sessionIdx  *SessionIndexStore
	logger      *zap.Logger
	// access enforces the app-access policy before an assertion is minted. Set
	// by Register. nil = policy NOT enforced (dangerous — always wire in prod).
	access AccessChecker
	// confirm mints/consumes the one-time SSO login-confirmation token. Set by
	// Register. nil = confirmation feature off (SP-initiated stays seamless).
	confirm *ssoflow.ConfirmStore
	// logoutTokens backs the sign-out confirmation page. Set by Register. nil =
	// a sign-out that needs confirming is refused.
	logoutTokens *ssoflow.LogoutConfirmStore
	// productName names the product on that page.
	productName func(context.Context) string
	// appRoles resolves the user's effective app roles (JIT elevations first) to
	// emit as a multi-value SAML attribute. nil = no role attribute.
	appRoles AppRoleResolver
	// backchannelClient overrides the package-level SSRF-safe
	// samlBackchannelClient when non-nil. Used in tests so an httptest SP on
	// loopback can receive IdP-initiated LogoutRequests; production always uses
	// the SSRF-safe client.
	backchannelClient httpDoer
}

// httpDoer is the minimal HTTP interface used by IdP-initiated SLO so tests can
// substitute a plain http.Client while production uses the SSRF-safe client.
type httpDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// SetURLProvider wires the runtime URL lookup. nil = stick with the
// issuer + portal URL captured at construction.
func (h *Handler) SetURLProvider(p urlswap.Provider) { h.urlProvider = p }

// SetProductName installs the product name lookup for the sign-out
// confirmation page. nil = the built-in name.
func (h *Handler) SetProductName(f func(context.Context) string) { h.productName = f }

func (h *Handler) resolveURLs(ctx context.Context, reqHost string) urlswap.URLs {
	return urlswap.Resolve(ctx, h.urlProvider, urlswap.URLs{
		Issuer: h.issuer,
		Portal: h.portalURL,
	}, reqHost)
}

// NewHandler creates a SAML handler. portalURL is where the user-facing
// login lives; empty falls back to issuer (single-domain deploy).
// sessionIdx may be nil — when nil the session index is not persisted
// (degrades gracefully; L3 SLO will simply find nothing to send).
func NewHandler(
	issuer string,
	portalURL string,
	appRes resolver.AppResolver,
	idRes resolver.IdentityResolver,
	sessRes resolver.SessionResolver,
	tenantRes resolver.TenantResolver,
	sessionIdx *SessionIndexStore,
	logger *zap.Logger,
) *Handler {
	if portalURL == "" {
		portalURL = issuer
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	return &Handler{
		issuer:     issuer,
		portalURL:  portalURL,
		appRes:     appRes,
		idRes:      idRes,
		sessRes:    sessRes,
		tenantRes:  tenantRes,
		sessionIdx: sessionIdx,
		logger:     logger,
	}
}

// RegisterRoutes registers SAML endpoints.
func (h *Handler) RegisterRoutes(rg *gin.RouterGroup) {
	saml := rg.Group("/saml/:app_code")
	{
		saml.GET("/metadata", h.metadata)
		saml.GET("/sso", h.ssoRedirect)
		saml.POST("/sso", h.ssoPost)
		// resume: portal redirects here after login. Carries the
		// in-flight request_id (the SP's AuthnRequest ID, decoded) and
		// relay_state so the response gets the matching InResponseTo
		// attribute. Avoids re-parsing the original SAMLRequest blob.
		saml.GET("/resume", h.ssoResume)
		saml.GET("/slo", h.slo)
		saml.POST("/slo", h.slo)
	}
}

// ssoResume picks up an SP-initiated flow after the user authenticated
// via the portal login page. Required because portal login is on the
// front-end and cannot replay a base64+DEFLATE SAMLRequest blob on its
// own; we pass the decoded ID forward instead.
func (h *Handler) ssoResume(c *gin.Context) {
	appCode := c.Param("app_code")
	requestID := c.Query("request_id")
	relayState := c.Query("relay_state")
	if requestID == "" {
		// No SP-initiated context to resume → behave like IdP-initiated.
		h.idpInitiatedSSO(c, appCode, relayState)
		return
	}
	h.processSSO(c, appCode, requestID, relayState)
}

// metadata returns the IDP metadata for the given application, generated by
// crewjam/saml so it always matches what the SSO handler actually emits.
func (h *Handler) metadata(c *gin.Context) {
	appCode := c.Param("app_code")
	app, err := h.appRes.GetApp(c.Request.Context(), appCode)
	if err != nil || app == nil {
		if err != nil {
			h.logger.Warn("saml metadata: resolve app failed", zap.String("app_code", appCode), zap.Error(err))
		}
		response.NotFound(c, errcode.NumNotFound, "application not found")
		return
	}

	_, cert, err := h.loadKeyAndCert(c.Request.Context(), app.ID)
	if err != nil {
		h.logger.Error("saml metadata: load signing cert failed", zap.Int64("app_id", app.ID), zap.Error(err))
		response.InternalError(c, "failed to load signing certificate", err)
		return
	}

	samlCfg := h.parseSAMLConfig(app.ProtocolConfig)
	idp, err := h.newIDP(c, appCode, samlCfg, nil, cert)
	if err != nil {
		h.logger.Error("saml metadata: build idp failed", zap.String("app_code", appCode), zap.Error(err))
		response.InternalError(c, "failed to build SAML metadata", err)
		return
	}

	out, err := xml.MarshalIndent(idp.Metadata(), "", "  ")
	if err != nil {
		h.logger.Error("saml metadata: marshal failed", zap.String("app_code", appCode), zap.Error(err))
		response.InternalError(c, "marshal metadata", err)
		return
	}
	c.Data(http.StatusOK, "application/xml", append([]byte(xml.Header), out...))
}

// loadKeyAndCert loads the app's active signing key + parsed X.509 certificate,
// lazy-minting when absent (matching the legacy behaviour). Used by the crewjam
// IdP for both metadata and response signing.
func (h *Handler) loadKeyAndCert(ctx context.Context, appID int64) (*rsa.PrivateKey, *x509.Certificate, error) {
	opts, err := h.loadSignOptions(ctx, appID)
	if err != nil {
		return nil, nil, err
	}
	der, err := pemCertBytes(opts.CertPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("decode cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("parse cert: %w", err)
	}
	return opts.Key, cert, nil
}

// newIDP constructs the crewjam IdentityProvider for an app + request, resolving
// the issuer/SSO/SLO URLs by request host.
func (h *Handler) newIDP(c *gin.Context, appCode string, cfg *SAMLConfig, key *rsa.PrivateKey, cert *x509.Certificate) (*crewjam.IdentityProvider, error) {
	urls := h.resolveURLs(c.Request.Context(), c.Request.Host)
	entityID := urls.Issuer
	ssoURL := fmt.Sprintf("%s/protocol/saml/%s/sso", entityID, appCode)
	return buildIdentityProvider(cfg, key, cert, entityID, ssoURL, sloLocation(entityID, appCode))
}

// sloLocation is an app's sign-out address, as the metadata publishes it.
func sloLocation(issuer, appCode string) string {
	return fmt.Sprintf("%s/protocol/saml/%s/slo", issuer, appCode)
}

// ssoRedirect handles SSO via HTTP-Redirect binding.
func (h *Handler) ssoRedirect(c *gin.Context) {
	appCode := c.Param("app_code")
	samlRequest := c.Query("SAMLRequest")
	relayState := c.Query("RelayState")

	if samlRequest == "" {
		// IDP-Initiated SSO (no AuthnRequest)
		h.idpInitiatedSSO(c, appCode, relayState)
		return
	}

	// Decode SAMLRequest (base64 + deflate for redirect binding)
	requestID, err := extractRequestID(samlRequest)
	if err != nil {
		h.logger.Warn("saml sso (redirect): decode SAMLRequest failed", zap.String("app_code", appCode), zap.Error(err))
		response.BadRequest(c, errcode.NumBadRequest, "invalid SAMLRequest")
		return
	}

	h.processSSO(c, appCode, requestID, relayState)
}

// ssoPost handles SSO via HTTP-POST binding.
func (h *Handler) ssoPost(c *gin.Context) {
	appCode := c.Param("app_code")
	samlRequest := c.PostForm("SAMLRequest")
	relayState := c.PostForm("RelayState")

	if samlRequest == "" {
		h.idpInitiatedSSO(c, appCode, relayState)
		return
	}

	requestID, err := extractRequestID(samlRequest)
	if err != nil {
		h.logger.Warn("saml sso (post): decode SAMLRequest failed", zap.String("app_code", appCode), zap.Error(err))
		response.BadRequest(c, errcode.NumBadRequest, "invalid SAMLRequest")
		return
	}

	h.processSSO(c, appCode, requestID, relayState)
}

// processSSO is the shared SSO logic for both bindings.
func (h *Handler) processSSO(c *gin.Context, appCode, requestID, relayState string) {
	app, err := h.appRes.GetApp(c.Request.Context(), appCode)
	if err != nil || app == nil {
		if err != nil {
			h.logger.Warn("saml sso: resolve app failed", zap.String("app_code", appCode), zap.Error(err))
		}
		response.NotFound(c, errcode.NumNotFound, "application not found")
		return
	}

	if app.Status != 1 {
		response.Error(c, http.StatusForbidden, errcode.NumForbiddenScope, "application is disabled", "")
		return
	}

	samlCfg := h.parseSAMLConfig(app.ProtocolConfig)

	// Applied before the login bounce so a portal launch that has to sign in
	// first still lands on the configured deep link after /resume.
	var relayOK bool
	if relayState, relayOK = effectiveRelayState(samlCfg, requestID, relayState); !relayOK {
		h.logger.Warn("saml sso: ignoring invalid default_relay_state", zap.String("app_code", appCode))
	}

	// Session lookup: try the dedicated protocol cookie first, fall back
	// to the portal cookie. IdP-initiated SSO from the portal "我的应用"
	// page lands here with only the portal session present — bouncing
	// such users through /login defeats SSO. Both cookies resolve through
	// the same SessionResolver, so the assertion is built from whichever
	// session is valid.
	var ssoSess *resolver.SSOSession
	if sc, cerr := c.Cookie("mxid_proto_sid"); cerr == nil && sc != "" {
		ssoSess, _ = h.sessRes.GetSSOSession(c.Request.Context(), sc)
	}
	if ssoSess == nil {
		if pc, cerr := c.Cookie("mxid_portal_sid"); cerr == nil && pc != "" {
			ssoSess, _ = h.sessRes.GetSSOSession(c.Request.Context(), pc)
		}
	}
	if ssoSess == nil {
		h.redirectToLogin(c, appCode, requestID, relayState)
		return
	}

	// SSO login confirmation (product rule, Google-style). Only SP-initiated
	// flows confirm — those carry an AuthnRequest (requestID != ""). IdP-initiated
	// portal launches have no AuthnRequest (requestID == "") and stay seamless.
	//   sso_deny=1 → user cancelled: POST a signed SAML error Response (Responder
	//     / AuthnFailed) back to the SP's ACS (spec-compliant, not a bare page).
	//   otherwise consume the one-time token; if absent → bounce to the confirm
	//     page, whose approve replays /resume with sso_confirm and whose cancel
	//     appends sso_deny=1.
	if requestID != "" && h.confirm != nil {
		if c.Query("sso_deny") == "1" {
			h.writeSAMLError(c, appCode, app.ID, samlCfg, requestID, relayState)
			return
		}
		if !h.confirm.Consume(c.Request.Context(), c.Query("sso_confirm"), ssoSess.UserID, app.ID) {
			h.redirectToConsent(c, app.ID, appCode, requestID, relayState)
			return
		}
	}

	// Pin the SSO session's tenant so the user-identity read below is
	// tenant-scoped under the gorm isolation plugin (protocol group has no
	// AuthMiddleware).
	c.Request = c.Request.WithContext(tenantscope.WithTenant(c.Request.Context(), ssoSess.TenantID))

	// Enforce the app-access policy BEFORE minting an assertion. Without this any
	// authenticated user could obtain a signed SAML assertion for any enabled
	// app, bypassing the admin's per-app allow/deny rules (the OIDC path already
	// enforces this via the bridge). Fail-closed: a checker error or a deny → 403.
	if h.access != nil {
		allowed, reason, aerr := h.access.CheckAppAccess(c.Request.Context(), ssoSess.UserID, app.ID, ssoSess.TenantID)
		if aerr != nil {
			h.logger.Error("saml sso: app-access check failed",
				zap.String("app_code", appCode), zap.Int64("user_id", ssoSess.UserID), zap.Error(aerr))
			response.Error(c, http.StatusForbidden, errcode.NumAccessDenied, "access denied", "")
			return
		}
		if !allowed {
			h.logger.Warn("saml sso: access denied by policy",
				zap.String("app_code", appCode), zap.Int64("user_id", ssoSess.UserID), zap.String("reason", reason))
			response.Error(c, http.StatusForbidden, errcode.NumAccessDenied, "access denied", reason)
			return
		}
	}

	// User authenticated — build assertion
	user, err := h.idRes.ResolveUser(c.Request.Context(), ssoSess.UserID)
	if err != nil {
		h.logger.Error("saml sso: resolve user identity failed",
			zap.String("app_code", appCode), zap.Int64("user_id", ssoSess.UserID), zap.Error(err))
		response.InternalError(c, "failed to resolve user identity", err)
		return
	}

	// Resolve subject according to app.subject_strategy. The strategy wins
	// over the legacy samlCfg.NameIDFormat — shared apps that picked
	// username_suffixed produce safe NameIDs across tenants.
	tenantCode := ""
	if h.tenantRes != nil && user.TenantID > 0 {
		tenantCode, _ = h.tenantRes.GetTenantCode(c.Request.Context(), user.TenantID)
	}
	subj, _ := resolver.ResolveSubject(c.Request.Context(), app.SubjectStrategy, resolver.SubjectInput{
		UserID:     user.ID,
		Username:   user.Username,
		Email:      user.Email,
		TenantID:   user.TenantID,
		TenantCode: tenantCode,
		ClientID:   app.ClientID,
	})
	var nameIDValue string
	if subj != nil && subj.Subject != "" {
		nameIDValue = subj.Subject
	} else {
		nameIDValue = h.resolveNameID(samlCfg.NameIDFormat, user)
	}

	// Build attribute map (adds tenant_code + adjusted username for cross-tenant disambiguation).
	attrs := h.buildAttributes(samlCfg, user)
	if tenantCode != "" {
		attrs["tenant_code"] = tenantCode
	}
	if subj != nil && subj.DisplayUsername != "" {
		attrs["username"] = subj.DisplayUsername
	}

	// Effective app roles (JIT elevations first) → emitted as a multi-value
	// attribute. Best-effort: a lookup failure just omits the role attribute.
	var roleCodes []string
	if h.appRoles != nil {
		roleCodes, _ = h.appRoles.ResolveAppRoleSAMLValues(c.Request.Context(), ssoSess.UserID, app.ID, ssoSess.TenantID)
	}

	// User group codes → emitted as a multi-value attribute, but ONLY when the
	// app opted in by naming a GroupAttribute (empty = groups not sent). Group
	// membership is already resolved on the IdentityInfo — no extra query.
	var groupCodes []string
	if samlCfg.GroupAttribute != "" {
		groupCodes = user.Groups
	}

	h.emitCrewjamResponse(c, appCode, app.ID, ssoSess.UserID, ssoSess.ExpiresAt, samlCfg, requestID, relayState, nameIDValue, attrs, roleCodes, groupCodes)
}

// multiValueAttr builds one SAML multi-value Attribute from a set of string
// values under the given name. Returns the zero Attribute when values is empty
// so callers can skip appending it.
func multiValueAttr(name string, values []string) crewjam.Attribute {
	vals := make([]crewjam.AttributeValue, len(values))
	for i, v := range values {
		vals[i] = crewjam.AttributeValue{Type: "xs:string", Value: v}
	}
	return crewjam.Attribute{
		Name:       name,
		NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
		Values:     vals,
	}
}

// buildResponseAttributes assembles the SAML AttributeStatement contents: the
// mapped user attributes, plus the app-role attribute (always, default name
// "roles") and — only when the app opted in by naming a GroupAttribute — the
// user-group attribute, then the app's static attributes. Roles and groups are
// independent multi-value attributes, so an SP receives both when groups are
// enabled.
func buildResponseAttributes(samlCfg *SAMLConfig, attrs map[string]string, roleCodes, groupCodes []string) []crewjam.Attribute {
	out := attrsToCrewjam(attrs)
	if len(roleCodes) > 0 {
		roleAttr := samlCfg.RoleAttribute
		if roleAttr == "" {
			roleAttr = "roles"
		}
		out = append(out, multiValueAttr(roleAttr, roleCodes))
	}
	if len(groupCodes) > 0 && samlCfg.GroupAttribute != "" {
		out = append(out, multiValueAttr(samlCfg.GroupAttribute, groupCodes))
	}
	for _, kv := range staticAttributePairs(samlCfg) {
		out = append(out, multiValueAttr(kv[0], []string{kv[1]}))
	}
	return out
}

// emitCrewjamResponse builds and writes the SAML Response via crewjam/saml,
// which signs the assertion (and response), handles NameID / Conditions /
// element ordering / canonicalisation, and renders the auto-submit POST form.
// Handles both SP-initiated (requestID set) and IdP-initiated (empty) flows.
func (h *Handler) emitCrewjamResponse(c *gin.Context, appCode string, appID, userID int64, loginExpiresAt time.Time, samlCfg *SAMLConfig, requestID, relayState, nameIDValue string, attrs map[string]string, roleCodes, groupCodes []string) {
	if samlCfg.encryptUnreadable {
		h.logger.Error("saml sso: encrypt_assertion is neither true nor false, sign-in refused",
			zap.String("app_code", appCode), zap.Int64("app_id", appID))
		response.InternalError(c, "")
		return
	}
	// Without a key to encrypt to, crewjam sends the assertion in the clear, and
	// a config stored before saving checked this may still lack one.
	if samlCfg.EncryptAssertion {
		if _, err := rsaPublicKeyFromCertPEM(samlCfg.SPCert); err != nil {
			h.logger.Error("saml sso: encrypt_assertion is on but sp_cert cannot be used, sign-in refused",
				zap.String("app_code", appCode), zap.Int64("app_id", appID), zap.Error(err))
			response.InternalError(c, "")
			return
		}
	}
	key, cert, err := h.loadKeyAndCert(c.Request.Context(), appID)
	if err != nil {
		h.logger.Error("saml sso: load signing key failed", zap.Int64("app_id", appID), zap.Error(err))
		response.InternalError(c, "failed to load signing key", err)
		return
	}
	idp, err := h.newIDP(c, appCode, samlCfg, key, cert)
	if err != nil {
		h.logger.Error("saml sso: build idp failed", zap.String("app_code", appCode), zap.Int64("app_id", appID), zap.Error(err))
		response.InternalError(c, "failed to build SAML identity provider", err)
		return
	}

	now := time.Now()
	customAttrs := buildResponseAttributes(samlCfg, attrs, roleCodes, groupCodes)
	session := &crewjam.Session{
		ID:               uuid.NewString(),
		CreateTime:       now,
		ExpireTime:       now.Add(time.Duration(samlCfg.SessionTTL) * time.Second),
		Index:            uuid.NewString(),
		NameID:           nameIDValue,
		NameIDFormat:     samlCfg.NameIDFormat,
		CustomAttributes: customAttrs,
	}

	// The raw SAMLRequest blob is only present on the SP's initial hit
	// (ssoRedirect/ssoPost). After a login or confirm bounce the flow resumes via
	// /resume (request_id only, no blob), and the login-confirm feature always
	// routes SP-initiated logins through /resume. So parse the blob only when it
	// is actually here; otherwise build the request manually (below) and stamp
	// the request ID so the Response still carries InResponseTo.
	hasRawRequest := c.Query("SAMLRequest") != "" || c.PostForm("SAMLRequest") != ""

	var req *crewjam.IdpAuthnRequest
	if requestID != "" && hasRawRequest {
		// ssoRedirect/ssoPost bounded the blob already; /resume, which has no use
		// for one, did not. The library's own limit is far looser.
		raw := c.Query("SAMLRequest")
		if c.Request.Method == http.MethodPost {
			raw = c.PostForm("SAMLRequest")
		}
		if _, err := extractRequestID(raw); err != nil {
			h.logger.Warn("saml sso: decode SAMLRequest failed",
				zap.String("app_code", appCode), zap.Int64("app_id", appID), zap.Error(err))
			response.BadRequest(c, errcode.NumBadRequest, "invalid SAMLRequest")
			return
		}
		// SP-initiated with the AuthnRequest in hand: parse + validate it.
		req, err = crewjam.NewIdpAuthnRequest(idp, c.Request)
		if err != nil {
			h.logger.Warn("saml sso: parse AuthnRequest failed",
				zap.String("app_code", appCode), zap.Int64("app_id", appID), zap.Error(err))
			response.BadRequest(c, errcode.NumBadRequest, "invalid SAML AuthnRequest")
			return
		}
		if err := req.Validate(); err != nil {
			h.logger.Warn("saml sso: validate AuthnRequest failed",
				zap.String("app_code", appCode), zap.Int64("app_id", appID), zap.Error(err))
			response.BadRequest(c, errcode.NumBadRequest, "SAML AuthnRequest validation failed")
			return
		}
	} else {
		// No AuthnRequest blob: IdP-initiated (requestID == "") OR an SP-initiated
		// resume/confirm replay (requestID != ""). Assemble the request + ACS from
		// the SP's registered metadata — the assertion always targets the
		// configured ACS, never a request-supplied one.
		req = &crewjam.IdpAuthnRequest{IDP: idp, HTTPRequest: c.Request, RelayState: relayState, Now: now}
		req.ServiceProviderMetadata, err = idp.ServiceProviderProvider.GetServiceProvider(c.Request, samlCfg.SPEntityID)
		if err != nil {
			h.logger.Error("saml sso (idp-initiated): resolve sp metadata failed",
				zap.String("app_code", appCode), zap.Int64("app_id", appID),
				zap.String("sp_entity_id", samlCfg.SPEntityID), zap.Error(err))
			response.InternalError(c, "failed to resolve service provider metadata", err)
			return
		}
		for di := range req.ServiceProviderMetadata.SPSSODescriptors {
			desc := &req.ServiceProviderMetadata.SPSSODescriptors[di]
			acs := desc.AssertionConsumerServices
			for ai := range acs {
				if acs[ai].Binding == crewjam.HTTPPostBinding {
					// MakeAssertion derefs req.SPSSODescriptor (for
					// AttributeConsumingServices); SP-initiated gets it
					// from Validate(), so IdP-initiated must set it too or
					// MakeAssertion nil-panics.
					req.SPSSODescriptor = desc
					req.ACSEndpoint = &acs[ai]
					break
				}
			}
			if req.ACSEndpoint != nil {
				break
			}
		}
		if req.ACSEndpoint == nil {
			h.logger.Warn("saml sso (idp-initiated): no POST ACS endpoint for SP",
				zap.String("app_code", appCode), zap.Int64("app_id", appID),
				zap.String("sp_entity_id", samlCfg.SPEntityID))
			response.InternalError(c, "no compatible assertion consumer endpoint for this application")
			return
		}
		// SP-initiated resume/confirm replay: stamp the original AuthnRequest ID so
		// the Response carries InResponseTo, and an IssueInstant so the assertion's
		// NotBefore is derived sanely (IdP-initiated leaves both zero-valued).
		if requestID != "" {
			req.Request.ID = requestID
			req.Request.IssueInstant = now
		}
	}

	if err := (crewjam.DefaultAssertionMaker{}).MakeAssertion(req, session); err != nil {
		h.logger.Error("saml sso: make assertion failed",
			zap.String("app_code", appCode), zap.Int64("app_id", appID), zap.Error(err))
		response.InternalError(c, "failed to build SAML assertion", err)
		return
	}

	// crewjam 0.5.x never writes SessionNotOnOrAfter (Session.ExpireTime is
	// unused), so session_ttl reached no SP. Set it here, after the assertion
	// is built and before WriteResponse signs it, so the signature covers it.
	if exp, ok := sessionNotOnOrAfter(samlCfg.SessionTTL, now, loginExpiresAt); ok {
		for i := range req.Assertion.AuthnStatements {
			req.Assertion.AuthnStatements[i].SessionNotOnOrAfter = &exp
		}
	}

	// Record the session index for IdP-initiated SLO (Task L3).
	// Best-effort: a Redis failure must not block the SSO response.
	if h.sessionIdx != nil {
		sessionTTL := time.Duration(samlCfg.SessionTTL) * time.Second
		if sessionTTL <= 0 {
			sessionTTL = 8 * time.Hour
		}
		ref := SAMLSessionRef{
			SessionIndex: session.Index,
			NameID:       session.NameID,
			SPEntityID:   samlCfg.SPEntityID,
			// Captured from the crewjam Session actually used to build this
			// assertion (session.NameIDFormat, set a few lines above from
			// samlCfg.NameIDFormat at assertion time) rather than re-read from
			// config later at SLO time, so a config change between SSO and
			// logout can't desync the LogoutRequest's NameID format from what
			// the SP was actually given.
			NameIDFormat: session.NameIDFormat,
		}
		if rerr := h.sessionIdx.Record(c.Request.Context(), userID, appID, ref, sessionTTL); rerr != nil {
			// Log but do not abort — SSO must succeed even if the index store is
			// down. The only cost is that IdP-initiated SLO can't reach this
			// session later.
			h.logger.Warn("saml: record session index failed",
				zap.Int64("user_id", userID), zap.Int64("app_id", appID), zap.Error(rerr))
		}
	}

	if err := req.WriteResponse(c.Writer); err != nil {
		h.logger.Error("saml sso: write saml response failed",
			zap.String("app_code", appCode), zap.Int64("app_id", appID), zap.Error(err))
		response.InternalError(c, "failed to write SAML response", err)
		return
	}
}

// idpInitiatedSSO handles IDP-Initiated SSO (no AuthnRequest).
func (h *Handler) idpInitiatedSSO(c *gin.Context, appCode, relayState string) {
	h.processSSO(c, appCode, "", relayState)
}

// errSLOUnavailable marks a LogoutRequest that could not be judged because the
// app lookup failed, errSLOConfig one whose app has an unreadable config. Both
// are faults on this side, not the sender's.
var (
	errSLOUnavailable = errors.New("app lookup failed")
	errSLOConfig      = errors.New("app protocol_config cannot be parsed")
)

// slo handles Single Logout.
//
// Open-redirect hardening: RelayState is attacker-controlled, so it is followed
// only when the request carries a LogoutRequest whose Issuer is the entity ID of
// the app this endpoint belongs to, AND it shares scheme and host with that
// app's registered SLO or ACS URL. Everything else lands on the portal.
func (h *Handler) slo(c *gin.Context) {
	// A LogoutRequest is authenticated BEFORE the SSO session is torn down or a
	// signed LogoutResponse is emitted: when the SP has a signing cert on file, a
	// request that does not verify changes nothing. One that does verify, and was
	// made just now for this endpoint, is the SP's own word and acts at once.
	//
	// Everything else, a call without a SAMLRequest, for an SP without a cert or
	// with an old request, comes with nothing but the cookie, which any site can
	// make a browser send.
	// It acts at once only when the browser says that the user, this site or a
	// page of the SP started it; otherwise the user is asked, and until they
	// confirm neither the session nor the SP hears of it (see logoutconfirm).
	req, err := h.logoutRequest(c)
	if err != nil {
		h.refuseSLO(c, err)
		return
	}

	sessionCookie, _ := c.Cookie("mxid_proto_sid")
	home, hasHome := urlswap.PortalHome(c.Request.Context(), h.urlProvider,
		urlswap.URLs{Issuer: h.issuer, Portal: h.portalURL})

	gate := logoutconfirm.Gate{Sessions: h.sessRes, Tokens: h.logoutTokens, ProductName: h.productName, Logger: h.logger}
	decision := gate.Check(c, sessionCookie, logoutconfirm.Request{
		Authenticated: req != nil && h.isCurrentWordOfSP(c.Request.Context(), req),
		AppURLs:       func() []string { return h.spURLs(c, req) },
		Home:          home,
		Fields:        sloFormFields(c, req),
		Query:         sloFormQuery(req),
	})
	if decision == logoutconfirm.Answered {
		return
	}
	if decision == logoutconfirm.End && sessionCookie != "" {
		_ = h.sessRes.DeleteSSOSession(c.Request.Context(), sessionCookie)
		c.SetSameSite(http.SameSiteLaxMode)
		c.SetCookie("mxid_proto_sid", "", -1, "/", "", false, true)
	}

	// SP-initiated SLO: a LogoutRequest is present. Answer with a signed
	// SAML LogoutResponse posted to the SP's SLS (HTTP-Redirect binding) so
	// the SP completes its own logout instead of hanging on the request.
	if redirectURL, ok := h.sloResponseRedirect(c, req); ok {
		c.Redirect(http.StatusFound, redirectURL)
		return
	}

	// An SP with no SLO URL. Honour a safe RelayState redirect, else, as for a
	// plain logout, land on the portal.
	if h.isAllowedSLORedirect(req) {
		c.Redirect(http.StatusFound, req.relayState)
		return
	}

	if hasHome {
		c.Redirect(http.StatusFound, home)
		return
	}
	response.OK(c, gin.H{"message": "logged out"})
}

// isCurrentWordOfSP reports whether req may sign the user out unasked. A
// signature proves who wrote the request, not when or for whom, so an old one,
// or one for another IdP, could otherwise be sent here by anyone who saw it.
func (h *Handler) isCurrentWordOfSP(ctx context.Context, req *sloRequest) bool {
	if !req.authenticated {
		return false
	}
	// No request host: the address compared with must not follow a header.
	issuer := h.resolveURLs(ctx, "").Issuer
	if err := req.checkCurrent(time.Now(), sloLocation(issuer, req.app.Code)); err != nil {
		h.logger.Info("saml slo: signed LogoutRequest does not act by itself",
			zap.String("app_code", req.app.Code), zap.Error(err))
		return false
	}
	return true
}

// spURLs returns the SP's registered ACS and SLO URLs, none when the app is
// disabled. req may be nil.
func (h *Handler) spURLs(c *gin.Context, req *sloRequest) []string {
	if req != nil {
		if req.app.Status != 1 {
			return nil
		}
		return []string{req.cfg.ACSURL, req.cfg.SLOURL}
	}
	app, err := h.appRes.GetApp(c.Request.Context(), c.Param("app_code"))
	if err != nil || app == nil || app.Status != 1 {
		return nil
	}
	cfg := h.parseSAMLConfig(app.ProtocolConfig)
	return []string{cfg.ACSURL, cfg.SLOURL}
}

// sloFormFields are the call's parameters as the confirmation form repeats them.
// The message is verified again when it comes back.
func sloFormFields(c *gin.Context, req *sloRequest) []logoutconfirm.Field {
	if req != nil && req.signedQuery != "" {
		return nil // in sloFormQuery, all of them
	}
	if req == nil {
		return []logoutconfirm.Field{{Name: "RelayState", Value: firstRelayState(c)}}
	}
	return []logoutconfirm.Field{
		{Name: "SAMLRequest", Value: req.encoded},
		{Name: "RelayState", Value: req.relayState},
	}
}

// maxSignedQuery bounds the query the page repeats. It cannot be shortened, as
// the signature covers it.
const maxSignedQuery = maxSAMLRequestXML

// sloFormQuery is the query of a signed redirect-binding message. One that is
// too long to repeat is left out: the user can still sign out, but the SP gets
// no answer.
func sloFormQuery(req *sloRequest) string {
	if req == nil || len(req.signedQuery) > maxSignedQuery {
		return ""
	}
	return req.signedQuery
}

// refuseSLO answers an SLO call that must not change anything.
func (h *Handler) refuseSLO(c *gin.Context, err error) {
	appCode := zap.String("app_code", c.Param("app_code"))
	switch {
	case errors.Is(err, errSLOUnavailable):
		h.logger.Error("saml slo: resolve app failed", appCode, zap.Error(err))
		response.Error(c, http.StatusServiceUnavailable, errcode.NumDependencyDown, "service temporarily unavailable", "")
	case errors.Is(err, errSLOConfig):
		h.logger.Error("saml slo: LogoutRequest refused", appCode, zap.Error(err))
		response.InternalError(c, "")
	default:
		h.logger.Warn("saml slo: LogoutRequest refused", appCode, zap.Error(err))
		response.BadRequest(c, errcode.NumSignatureFailed, "invalid LogoutRequest signature")
	}
}

// sloRequest is the LogoutRequest an SLO call acts on. Everything taken from the
// message is read once, on the way in, so that what was authenticated is what is
// used: past logoutRequest nothing reads the query or the body.
type sloRequest struct {
	app *resolver.AppConfig
	cfg *SAMLConfig
	samlRequestHead
	// relayState is covered by the signature on the redirect binding only. On
	// HTTP-POST SAML leaves it unsigned (saml-bindings §3.5.3).
	relayState string
	// authenticated: the signature was checked, as opposed to the SP having no
	// cert to check it with.
	authenticated bool
	// encoded is the message as it came. Not set when signedQuery is.
	encoded string
	// signedQuery is the query of an authenticated redirect-binding message.
	signedQuery string
}

// logoutRequest returns the call's LogoutRequest, authenticated when the SP has
// a signing cert on file: the signature must verify and the Issuer must be the
// SP's own entity ID. An SP without a cert has nothing to verify against and is
// let through (legacy SPs that don't sign logout), though a message that is not a
// LogoutRequest is refused all the same. It returns nil when there is no
// SAMLRequest or the app does not exist: a plain logout, which neither answers
// the SP nor follows a RelayState.
func (h *Handler) logoutRequest(c *gin.Context) (*sloRequest, error) {
	query, body := c.Query("SAMLRequest"), c.PostForm("SAMLRequest")
	// Any copy counts here, or an empty first one would hide the others.
	if body == "" && strings.Join(c.QueryArray("SAMLRequest"), "") == "" {
		return nil, nil
	}
	app, err := h.appRes.GetApp(c.Request.Context(), c.Param("app_code"))
	if err != nil && !dberr.IsNotFound(err) {
		return nil, fmt.Errorf("%w: %w", errSLOUnavailable, err)
	}
	if err != nil || app == nil {
		h.logger.Warn("saml slo: unknown app", zap.String("app_code", c.Param("app_code")))
		return nil, nil
	}
	cfg, err := decodeSAMLConfig(app.ProtocolConfig)
	if err != nil {
		// Without its config there is no telling whether the SP has a cert.
		return nil, fmt.Errorf("%w: %w", errSLOConfig, err)
	}

	req := &sloRequest{app: app, cfg: cfg}
	if cfg.SPCert != "" {
		if err := authenticateLogout(c, query, body, req); err != nil {
			return nil, err
		}
		return req, nil
	}

	req.encoded = query
	if req.encoded == "" {
		req.encoded = body
	}
	xmlBytes, err := decodeSAMLRequest(req.encoded)
	if err != nil {
		return nil, err
	}
	if req.samlRequestHead, err = parseLogoutRequestHead(xmlBytes); err != nil {
		return nil, err
	}
	req.relayState = firstRelayState(c)
	return req, nil
}

// authenticateLogout verifies a LogoutRequest from an SP with a cert on file and
// fills req with what the handler may use of it.
func authenticateLogout(c *gin.Context, query, body string, req *sloRequest) (err error) {
	rawQuery := c.Request.URL.RawQuery
	switch {
	case query != "" && body != "" && query != body:
		// Which one counts is exactly the ambiguity an attacker would use.
		return errors.New("different SAMLRequest in query and body")
	case query != "":
		verified, err := verifyRedirectSignature(rawQuery, req.cfg.SPCert)
		if err != nil {
			return err
		}
		xmlBytes, err := decodeSAMLRequest(verified.samlRequest)
		if err != nil {
			return err
		}
		if req.samlRequestHead, err = parseLogoutRequestHead(xmlBytes); err != nil {
			return err
		}
		req.relayState = logoutconfirm.ReturnAddress(verified.relayState)
		req.signedQuery = verified.query
	default:
		// A query with a repeated parameter may be a redirect-binding message
		// whose SAMLRequest hides behind an empty copy.
		for _, key := range redirectParams {
			if _, _, err := parseRawRedirectParam(rawQuery, key); err != nil {
				return err
			}
		}
		if req.samlRequestHead, err = verifyPostSignature(body, req.cfg.SPCert); err != nil {
			return err
		}
		req.relayState = firstRelayState(c)
		req.encoded = body
	}
	// The key alone does not name the sender: one cert may serve several SPs.
	if req.Issuer == "" || req.Issuer != req.cfg.SPEntityID {
		return errors.New("Issuer is not the SP's entity ID")
	}
	req.authenticated = true
	return nil
}

// firstRelayState reads a RelayState that no signature covers.
func firstRelayState(c *gin.Context) string {
	rs := c.Query("RelayState")
	if rs == "" {
		rs = c.PostForm("RelayState")
	}
	return logoutconfirm.ReturnAddress(rs)
}

// sloResponseRedirect builds the SP SLS redirect URL carrying a signed SAML
// LogoutResponse for an SP-initiated SLO. Returns ("", false) when there is no
// LogoutRequest to answer, or the SP / signing material can't be resolved — the
// caller then falls back to a plain logout.
func (h *Handler) sloResponseRedirect(c *gin.Context, req *sloRequest) (string, bool) {
	if req == nil || req.ID == "" || req.cfg.SLOURL == "" {
		return "", false
	}

	key, _, err := h.loadKeyAndCert(c.Request.Context(), req.app.ID)
	if err != nil {
		return "", false
	}

	issuer := h.resolveURLs(c.Request.Context(), c.Request.Host).Issuer
	redirectURL, err := buildLogoutResponseRedirect(req.cfg.SLOURL, issuer, req.ID, req.relayState, key)
	if err != nil {
		return "", false
	}
	return redirectURL, true
}

// isAllowedSLORedirect runs the RelayState check described on slo(). req has
// already passed authentication where the SP has a cert on file.
func (h *Handler) isAllowedSLORedirect(req *sloRequest) bool {
	// FAIL-CLOSED: without a LogoutRequest issued by this app there is nothing
	// to bind RelayState to — an attacker could otherwise just omit the
	// SAMLRequest (plain GET /slo?RelayState=https://evil), or send another
	// app's.
	if req == nil || req.Issuer == "" || req.Issuer != req.cfg.SPEntityID {
		return false
	}
	target, err := url.Parse(req.relayState)
	if err != nil || !isSafeSLORedirect(req.relayState) {
		return false
	}

	// RelayState must match the SP's registered SLO/ACS URL on scheme + host.
	// This binds the landing target to the SP that initiated the logout instead
	// of accepting any https host.
	for _, candidate := range []string{req.cfg.SLOURL, req.cfg.ACSURL} {
		regURL, err := url.Parse(candidate)
		if err != nil || regURL.Host == "" {
			continue
		}
		if strings.EqualFold(regURL.Host, target.Host) &&
			strings.EqualFold(regURL.Scheme, target.Scheme) {
			return true
		}
	}
	return false
}

// isSafeSLORedirect rejects schemes / shapes that turn the SLO endpoint
// into an open-redirect oracle. Shape only: that the target belongs to the SP
// is isAllowedSLORedirect's job.
func isSafeSLORedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() {
		return false
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return false
	}
	// "https://evil.example@sp.example.com/" reads as another host.
	if u.User != nil {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		host := u.Hostname()
		return host == "localhost" || host == "127.0.0.1" || host == "::1"
	}
	return false
}

// Helper methods

// decodeSAMLConfig applies a stored protocol_config over the defaults. On error
// the returned config still holds every key that could be read.
func decodeSAMLConfig(raw json.RawMessage) (*SAMLConfig, error) {
	cfg := Defaults()
	if len(raw) == 0 {
		return cfg, nil
	}
	cfg.encryptUnreadable = !boolOrUnset(raw, "encrypt_assertion")
	return cfg, json.Unmarshal(raw, cfg)
}

// boolOrUnset reports whether the object in raw holds nothing but true, false or
// null under key, in any spelling json.Unmarshal would take for key.
func boolOrUnset(raw json.RawMessage, key string) bool {
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return false
	}
	for k, v := range doc {
		if _, isBool := v.(bool); strings.EqualFold(k, key) && v != nil && !isBool {
			return false
		}
	}
	return true
}

// parseSAMLConfig is decodeSAMLConfig for sign-in and metadata, which carry on
// with the keys that could be read. Sign-in checks encryptUnreadable.
func (h *Handler) parseSAMLConfig(raw json.RawMessage) *SAMLConfig {
	cfg, _ := decodeSAMLConfig(raw)
	return cfg
}

func (h *Handler) resolveNameID(format string, user *resolver.IdentityInfo) string {
	switch format {
	case NameIDEmail:
		return user.Email
	case NameIDPersistent:
		return fmt.Sprintf("%d", user.ID)
	default:
		return user.Username
	}
}

func (h *Handler) buildAttributes(cfg *SAMLConfig, user *resolver.IdentityInfo) map[string]string {
	attrs := make(map[string]string)
	userMap := map[string]string{
		"username":     user.Username,
		"email":        user.Email,
		"display_name": user.DisplayName,
		"phone":        user.Phone,
		"avatar":       user.Avatar,
	}

	for userAttr, samlAttr := range cfg.AttributeMapping {
		if val, ok := userMap[userAttr]; ok && val != "" {
			attrs[samlAttr] = val
		}
	}
	return attrs
}

// loadSignOptions fetches the active signing cert for the app and
// returns parsed key + PEM. Private key is master-key-decrypted upstream
// by the cert adapter; here we just parse PEM into *rsa.PrivateKey.
func (h *Handler) loadSignOptions(ctx context.Context, appID int64) (*SignOptions, error) {
	certs, err := h.appRes.ListCerts(ctx, appID)
	if err != nil {
		return nil, fmt.Errorf("list certs: %w", err)
	}
	if len(certs) == 0 {
		// Lazy mint to match metadata handler behaviour — operators expect
		// signing to "just work" once an app exists.
		minted, mErr := h.appRes.MintSigningCert(ctx, appID)
		if mErr != nil {
			return nil, fmt.Errorf("mint signing cert: %w", mErr)
		}
		certs = []*resolver.CertConfig{minted}
	}
	c := certs[0]
	block, _ := pem.Decode([]byte(c.PrivateKey))
	if block == nil {
		return nil, fmt.Errorf("private key PEM not decodable")
	}
	var key *rsa.PrivateKey
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		key = k
	} else if any, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		var ok bool
		if key, ok = any.(*rsa.PrivateKey); !ok {
			return nil, fmt.Errorf("private key not RSA")
		}
	} else {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	return &SignOptions{Key: key, CertPEM: c.PublicKey}, nil
}

func (h *Handler) redirectToLogin(c *gin.Context, appCode, requestID, relayState string) {
	urls := h.resolveURLs(c.Request.Context(), c.Request.Host)
	base := urls.Portal
	if base == "" {
		base = urls.Issuer
	}
	// Escaped: a RelayState is often a URL with its own '&' and '#' (an AWS
	// shortcut link has both), and unescaped those split the login URL's query
	// or start its fragment, so /resume got a truncated RelayState back.
	loginURL := fmt.Sprintf("%s/login?protocol=saml&app_code=%s&request_id=%s&relay_state=%s",
		base, url.QueryEscape(appCode), url.QueryEscape(requestID), url.QueryEscape(relayState))
	c.Redirect(http.StatusFound, loginURL)
}

// extractRequestID decodes a SAMLRequest and extracts the ID attribute.
func extractRequestID(encoded string) (string, error) {
	xmlBytes, err := decodeSAMLRequest(encoded)
	if err != nil {
		return "", err
	}
	head, err := parseSAMLRequestHead(xmlBytes)
	if err != nil {
		return "", fmt.Errorf("parse AuthnRequest: %w", err)
	}
	if head.ID == "" {
		return "", fmt.Errorf("AuthnRequest missing ID attribute")
	}
	return head.ID, nil
}
