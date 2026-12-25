package oidcop

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/imkerbos/mxid/internal/protocol/resolver"
	"github.com/imkerbos/mxid/pkg/tenantscope"
)

// AppRoleResolver returns the role codes a user has for a given app.
// Emitted as the `app_roles` claim in id_token / userinfo so RPs (Grafana,
// Jenkins, …) can map roles from it directly instead of writing JMESPath
// against the raw `groups` claim. Mirrors internal/protocol/oidc.AppRoleResolver
// so the same approle adapter instance (app/adapters_oidc.go's
// oidcAppRolesAdapter) wires into both OIDC engines unchanged.
type AppRoleResolver interface {
	ResolveAppRoles(ctx context.Context, userID, appID, tenantID int64) ([]string, error)
}

// ClaimsStore fills OIDC claims from MXID identity. Standard scope-driven claims
// come from the shared IdentityResolver; per-app declarative mappers are layered
// on top (the commercial-IdP "claim mapper" feature). tenants and appRoles are
// optional (nil-safe): a nil tenants resolver just omits tenant_code, a nil
// appRoles resolver just omits app_roles — mirroring the hand-rolled engine's
// own `if h.appRoles != nil` / `if h.tenantRes != nil` guards
// (internal/protocol/oidc/handler.go:154, 704).
type ClaimsStore struct {
	identity resolver.IdentityResolver
	apps     resolver.AppResolver
	tenants  resolver.TenantResolver
	appRoles AppRoleResolver
}

var _ ClaimsResolver = (*ClaimsStore)(nil)
var _ UserStatusResolver = (*ClaimsStore)(nil)
var _ ResourceUserResolver = (*ClaimsStore)(nil)

// accessTokenReservedClaims may only be set by MXID itself in a JWT access
// token. A resource server authorizes on token_use / groups / app_roles, and
// claim mappers are admin-configured with arbitrary names and partly
// user-editable sources (display name, phone), so a mapper must never be able
// to write them.
var accessTokenReservedClaims = []string{
	"token_use", "jti", "groups", "app_roles", "tenant_code", "preferred_username",
	"iss", "sub", "aud", "exp", "iat", "nbf", "azp", "client_id", "scope", "sid",
	// Registered claims zitadel leaves empty in an access token. omitempty
	// drops the registered field, so a mapper value would survive the merge —
	// and a gateway gating on amr/acr would trust a forged MFA assertion.
	"acr", "amr", "auth_time", "nonce", "act",
}

// idTokenForbiddenClaims never appear in an id_token or userinfo. They are
// what a resource server uses to tell an access token from an id_token, so a
// mapper writing them would let an id_token pass for an access token.
var idTokenForbiddenClaims = []string{"token_use", "jti"}

// userStatusActive mirrors user.StatusActive (1). Duplicated locally — same
// pattern as internal/protocol/oidc/handler.go's own local const — to avoid
// pulling the user domain package into the protocol layer.
const userStatusActive = 1

// NewClaimsStore wires a ClaimsStore. tenants/appRoles may be nil; see the
// ClaimsStore doc comment for what that degrades to.
func NewClaimsStore(identity resolver.IdentityResolver, apps resolver.AppResolver, tenants resolver.TenantResolver, appRoles AppRoleResolver) *ClaimsStore {
	return &ClaimsStore{identity: identity, apps: apps, tenants: tenants, appRoles: appRoles}
}

// IsUserActive implements oidcop.UserStatusResolver for the refresh-token
// disabled-account guard: a disabled/offboarded user's refresh token must
// stop minting new tokens immediately rather than lingering until the
// token's own expiry. Mirrors internal/protocol/oidc/handler.go:838's
// `refreshInfo == nil || refreshInfo.Status != userStatusActive` check —
// including failing closed (deny) when the user can't be resolved at all.
func (s *ClaimsStore) IsUserActive(ctx context.Context, userID string) (bool, error) {
	uid, err := strconv.ParseInt(userID, 10, 64)
	if err != nil {
		return false, fmt.Errorf("invalid subject %q: %w", userID, err)
	}
	// The token endpoint has no session cookie, so — unlike the SAML/CAS handlers
	// and the retired hand-rolled OIDC engine, which set tenantscope.WithTenant
	// from the SSO session — there is no tenant in this context, and the
	// fail-closed tenantscope plugin would reject the user lookup. The subject is
	// a globally-unique snowflake id, so resolving it cross-tenant returns exactly
	// that one user with no cross-tenant leak (app_roles/tenant_code below still
	// scope by the resolved user's explicit tenant id).
	ctx = tenantscope.WithCrossTenant(ctx)
	info, err := s.identity.ResolveUser(ctx, uid)
	if err != nil || info == nil {
		return false, nil
	}
	return info.Status == userStatusActive, nil
}

// SetUserinfo populates the userinfo response (also feeds the id_token when the
// client asserts userinfo claims). Standard claims + groups + per-app mappers.
func (s *ClaimsStore) SetUserinfo(ctx context.Context, info *oidc.UserInfo, userID, clientID string, scopes []string) error {
	uid, err := strconv.ParseInt(userID, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid subject %q: %w", userID, err)
	}
	// See IsUserActive: no session tenant at the token endpoint. The subject is a
	// globally-unique id; resolve the whole claims chain (identity, mappers,
	// subject strategy, app_roles) cross-tenant so the fail-closed tenantscope
	// plugin admits the user lookup. app_roles/tenant_code still pass the
	// resolved user's explicit tenant id, so no cross-tenant data is emitted.
	ctx = tenantscope.WithCrossTenant(ctx)
	claims, err := s.identity.ResolveClaims(ctx, uid, scopes)
	if err != nil {
		return err
	}
	if sub, ok := claims["sub"].(string); ok {
		info.Subject = sub
	}
	for k, v := range claims {
		if k == "sub" {
			continue
		}
		info.AppendClaims(k, v)
	}
	// Per-app declarative mappers, then the subject-strategy override +
	// tenant_code + preferred_username + app_roles (all keyed off the same
	// (user, app) pair, applied last so they win over the bare identity
	// defaults above — e.g. preferred_username set by the profile scope).
	identity, app, mappers := s.identityAppAndMappers(ctx, uid, clientID)
	for k, v := range applyClaimMappers(nil, mappers, identity, scopes) {
		if slices.Contains(idTokenForbiddenClaims, k) {
			continue
		}
		info.AppendClaims(k, v)
	}
	s.applySubjectAndRoles(ctx, info, uid, app, identity)
	return nil
}

// ResolveUserTenant implements ResourceUserResolver. Cross-tenant for the same
// reason as IsUserActive; an unresolvable user is an error (fail closed).
func (s *ClaimsStore) ResolveUserTenant(ctx context.Context, userID string) (int64, bool, error) {
	uid, err := strconv.ParseInt(userID, 10, 64)
	if err != nil {
		return 0, false, fmt.Errorf("invalid subject %q: %w", userID, err)
	}
	info, err := s.identity.ResolveUser(tenantscope.WithCrossTenant(ctx), uid)
	if err != nil {
		return 0, false, err
	}
	if info == nil {
		return 0, false, fmt.Errorf("user %d not found", uid)
	}
	return info.TenantID, info.Status == userStatusActive, nil
}

// AccessTokenClaims builds the private claims of a JWT access token. Unlike
// PrivateClaims it fails instead of degrading: a token missing its groups
// would be authorized as a user with no groups, which is a quiet wrong answer
// rather than a refusal. Mapper output is applied first and the reserved
// claims are then removed and written by MXID, so no mapper can forge them.
func (s *ClaimsStore) AccessTokenClaims(ctx context.Context, userID, clientID string, scopes []string) (map[string]any, error) {
	uid, err := strconv.ParseInt(userID, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid subject %q: %w", userID, err)
	}
	ctx = tenantscope.WithCrossTenant(ctx)
	info, err := s.identity.ResolveUser(ctx, uid)
	if err != nil {
		return nil, fmt.Errorf("resolve user: %w", err)
	}
	if info == nil {
		return nil, fmt.Errorf("user %d not found", uid)
	}
	app, err := s.apps.GetAppByClientID(ctx, clientID)
	if err != nil {
		return nil, fmt.Errorf("resolve app: %w", err)
	}
	if app == nil {
		return nil, fmt.Errorf("app %s not found", clientID)
	}
	mappers := parseClientConfig(app.ProtocolConfig).ClaimMappers
	s.loadIdentityBindings(ctx, info, mappers)

	out := applyClaimMappers(nil, mappers, info, scopes)
	for _, k := range accessTokenReservedClaims {
		delete(out, k)
	}
	if slices.Contains(scopes, "groups") {
		groups := info.Groups
		if groups == nil {
			groups = []string{}
		}
		out["groups"] = groups
	}
	subj := s.resolveSubject(ctx, app, info)
	if subj.TenantCode != "" {
		out["tenant_code"] = subj.TenantCode
	}
	if subj.DisplayUsername != "" {
		out["preferred_username"] = subj.DisplayUsername
	}
	if s.appRoles != nil {
		roles, err := s.appRoles.ResolveAppRoles(ctx, uid, app.ID, info.TenantID)
		if err != nil {
			return nil, fmt.Errorf("resolve app roles: %w", err)
		}
		if len(roles) > 0 {
			out["app_roles"] = roles
		}
	}
	out["token_use"] = "access"
	return out, nil
}

// PrivateClaims returns the non-standard claims to embed in the id_token (and a
// JWT access token, if used): groups + per-app mapped claims. Standard profile/
// email claims are served from the userinfo endpoint, not duplicated here.
func (s *ClaimsStore) PrivateClaims(ctx context.Context, userID, clientID string, scopes []string) (map[string]any, error) {
	uid, err := strconv.ParseInt(userID, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid subject %q: %w", userID, err)
	}
	info, app, mappers := s.identityAppAndMappers(ctx, uid, clientID)
	out := map[string]any{}
	if slices.Contains(scopes, "groups") && info != nil {
		if info.Groups == nil {
			out["groups"] = []string{}
		} else {
			out["groups"] = info.Groups
		}
	}
	applyClaimMappers(out, mappers, info, scopes)
	if app != nil && info != nil {
		subj := s.resolveSubject(ctx, app, info)
		if subj.TenantCode != "" {
			out["tenant_code"] = subj.TenantCode
		}
		if subj.DisplayUsername != "" {
			out["preferred_username"] = subj.DisplayUsername
		}
		if s.appRoles != nil {
			if roles, err := s.appRoles.ResolveAppRoles(ctx, uid, app.ID, info.TenantID); err == nil && len(roles) > 0 {
				out["app_roles"] = roles
			}
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// sessionCarrier is implemented by authRequest (see authrequest.go). Kept as
// a local interface — rather than depending on the concrete type — since the
// op.IDTokenRequest the library hands SetUserinfoFromRequest may in principle
// be any request shape; only ones carrying a session id contribute `sid`.
type sessionCarrier interface {
	GetSessionID() string
}

// SetUserinfoFromRequest implements op.CanSetUserinfoFromRequest, the optional
// hook pkg/op/token.go's CreateIDToken calls (when implemented by Storage)
// while assembling id_token claims, receiving the full request instead of
// just scopes.
//
// It delegates to ClaimsStore.SetUserinfo using request.GetSubject() (the raw
// internal user id — see authRequest.GetSubject()) and request.GetClientID(),
// the SAME two inputs SetUserinfoFromToken uses for /userinfo and
// SetIntrospectionFromToken uses for introspection. That shared code path is
// what guarantees `sub` (after the subject-strategy override), `app_roles`,
// `tenant_code` and `preferred_username` are identical across id_token,
// userinfo, and introspection for a given (app, user) — see
// ClaimsStore.applySubjectAndRoles. s.claims is nil in a few minimal test
// harnesses (e.g. the WS2 sid-only fixtures); guarded rather than assumed
// non-nil.
//
// It also layers the shared protocol session id — set on the auth request by
// the login bridge (bridge.go) — onto the id_token as `sid`. An empty session
// id (never populated, e.g. a non-interactive grant) emits no `sid` claim
// rather than a fabricated one. This is what makes OIDC back-channel logout
// (WS2) possible: the RP's logout_token must carry the same `sid` its
// id_token did, so the RP can correlate the logout to the right local
// session.
func (s *Storage) SetUserinfoFromRequest(ctx context.Context, userinfo *oidc.UserInfo, request op.IDTokenRequest, scopes []string) error {
	if s.claims != nil {
		if err := s.claims.SetUserinfo(ctx, userinfo, request.GetSubject(), request.GetClientID(), scopes); err != nil {
			return err
		}
	}
	if sc, ok := request.(sessionCarrier); ok {
		if sid := sc.GetSessionID(); sid != "" {
			userinfo.AppendClaims("sid", sid)
		}
	}
	// Last: the record is keyed by the claims the id_token ends up with.
	return s.recordHintUser(ctx, userinfo, request)
}

// identityAppAndMappers loads the user identity, the app config, and the
// client's claim mappers. Any of them may be nil/empty; callers tolerate that.
func (s *ClaimsStore) identityAppAndMappers(ctx context.Context, uid int64, clientID string) (*resolver.IdentityInfo, *resolver.AppConfig, []claimMapper) {
	info, err := s.identity.ResolveUser(ctx, uid)
	if err != nil {
		info = nil
	}
	app, err := s.apps.GetAppByClientID(ctx, clientID)
	if err != nil || app == nil {
		return info, nil, nil
	}
	mappers := parseClientConfig(app.ProtocolConfig).ClaimMappers
	s.loadIdentityBindings(ctx, info, mappers)
	return info, app, mappers
}

// loadIdentityBindings fills info.Identities, but only when one of this app's
// mappers actually addresses `user.identity.*`. Every id_token, userinfo and
// introspection response passes through here, so an unconditional lookup would
// put a query on the hot path of every app — including the ones that have no
// use for an external id.
//
// A failed lookup leaves Identities nil rather than failing the token: the
// mapper then emits no claim, which is the same outcome as an unlinked user.
// Claim assembly must not break on an optional projection, for the same reason
// resolveSubject falls back instead of erroring.
func (s *ClaimsStore) loadIdentityBindings(ctx context.Context, info *resolver.IdentityInfo, mappers []claimMapper) {
	if info == nil || !mappersNeedIdentities(mappers) {
		return
	}
	br, ok := s.identity.(resolver.IdentityBindingResolver)
	if !ok {
		return
	}
	if bindings, err := br.ResolveIdentityBindings(ctx, info.ID); err == nil {
		info.Identities = bindings
	}
}

// mappersNeedIdentities reports whether any mapper reads an external binding.
func mappersNeedIdentities(mappers []claimMapper) bool {
	for _, m := range mappers {
		if strings.HasPrefix(m.Source, identitySourcePrefix) {
			return true
		}
	}
	return false
}

// applySubjectAndRoles overrides `sub` per the app's subject_strategy and
// appends tenant_code / preferred_username / app_roles onto the claims being
// assembled for id_token, userinfo, or introspection. Ported from the
// hand-rolled engine's resolveSubject + AppRoleResolver call sites
// (internal/protocol/oidc/handler.go:149-174, 692-708, 1021-1029). No-op when
// the app or the user identity can't be resolved — mirrors the hand-rolled
// engine falling back to the un-overridden claims map on the same condition.
func (s *ClaimsStore) applySubjectAndRoles(ctx context.Context, info *oidc.UserInfo, uid int64, app *resolver.AppConfig, identity *resolver.IdentityInfo) {
	if app == nil || identity == nil {
		return
	}
	subj := s.resolveSubject(ctx, app, identity)
	if subj.Subject != "" {
		info.Subject = subj.Subject
	}
	if subj.TenantCode != "" {
		info.AppendClaims("tenant_code", subj.TenantCode)
	}
	if subj.DisplayUsername != "" {
		info.AppendClaims("preferred_username", subj.DisplayUsername)
	}
	if s.appRoles != nil {
		// tenantID is the USER's tenant (identity.TenantID), not the app's —
		// shared apps (ScopeShared) serve users from multiple tenants, and
		// role bindings are scoped to the user's own tenant. Matches the
		// hand-rolled engine's ac.TenantID (the authenticated user's tenant
		// captured at /authorize time). Passed explicitly per the WS5
		// constraint: the bridge carries no tenantscope context.
		if roles, err := s.appRoles.ResolveAppRoles(ctx, uid, app.ID, identity.TenantID); err == nil && len(roles) > 0 {
			info.AppendClaims("app_roles", roles)
		}
	}
}

// resolveSubject computes the (sub, display_username, tenant_code) triple for
// the given app + user via the shared cross-protocol resolver.ResolveSubject,
// applying the app's subject_strategy (pairwise / persistent_id / email /
// username_suffixed / username). Ported from
// internal/protocol/oidc/handler.go:149-174. tenantID is passed explicitly to
// the TenantResolver — the oidcop bridge sets no tenantscope context. Falls
// back to the opaque snowflake id on any resolution error, same as the
// hand-rolled engine — claim assembly must never fail purely on a
// subject-strategy lookup.
func (s *ClaimsStore) resolveSubject(ctx context.Context, app *resolver.AppConfig, info *resolver.IdentityInfo) *resolver.SubjectOutput {
	tenantCode := ""
	if s.tenants != nil && info.TenantID > 0 {
		tenantCode, _ = s.tenants.GetTenantCode(ctx, info.TenantID)
	}
	out, err := resolver.ResolveSubject(ctx, app.SubjectStrategy, resolver.SubjectInput{
		UserID:     info.ID,
		Username:   info.Username,
		Email:      info.Email,
		TenantID:   info.TenantID,
		TenantCode: tenantCode,
		ClientID:   app.ClientID,
	})
	if err != nil || out == nil {
		return &resolver.SubjectOutput{
			Subject:         strconv.FormatInt(info.ID, 10),
			DisplayUsername: info.Username,
			TenantCode:      tenantCode,
		}
	}
	return out
}

// applyClaimMappers projects per-app mappers into claims. Each mapper's Scope
// (when set and not "*") gates emission against the requested scopes. Path
// resolution walks IdentityInfo by dotted segments only — arbitrary state is not
// addressable (no data-exfil surface).
func applyClaimMappers(claims map[string]any, mappers []claimMapper, info *resolver.IdentityInfo, scopes []string) map[string]any {
	if claims == nil {
		claims = map[string]any{}
	}
	if len(mappers) == 0 || info == nil {
		return claims
	}
	for _, m := range mappers {
		if m.Claim == "" || m.Source == "" {
			continue
		}
		if m.Scope != "" && m.Scope != "*" && !slices.Contains(scopes, m.Scope) {
			continue
		}
		if val, ok := resolveClaimSource(m.Source, info); ok {
			claims[m.Claim] = val
		}
	}
	return claims
}

// identitySourcePrefix is the claim-mapper source namespace for external
// identity bindings: user.identity.<provider>.<field>.
const identitySourcePrefix = "user.identity."

// resolveClaimSource walks dotted path segments rooted at "user": e.g.
// user.email, user.groups, user.detail.<key>, user.tenant_id,
// user.identity.<provider>.<field>.
//
// An unrecognised path returns false and the mapper emits nothing. That is
// deliberate — a typo must not fabricate a claim — but it is also silent, so
// the integration docs are the only place a wrong path gets caught. Keep
// docs/integrations/README.md's list of valid sources in step with this
// function.
func resolveClaimSource(path string, info *resolver.IdentityInfo) (any, bool) {
	parts := strings.Split(path, ".")
	if len(parts) < 2 || parts[0] != "user" {
		return nil, false
	}
	if parts[1] == "detail" {
		if len(parts) != 3 || info.Detail == nil {
			return nil, false
		}
		v, ok := info.Detail[parts[2]]
		return v, ok
	}
	if parts[1] == "identity" {
		// user.identity.<provider>.<field>
		if len(parts) != 4 || info.Identities == nil {
			return nil, false
		}
		fields, ok := info.Identities[parts[2]]
		if !ok {
			return nil, false
		}
		return zeroToNil(fields[parts[3]])
	}
	if len(parts) != 2 {
		return nil, false
	}
	switch parts[1] {
	case "id":
		// A JSON number, which is what this has always emitted — and wrong for
		// any relying party that parses with JavaScript: a snowflake id is
		// ~3.9e17, past 2^53, so JSON.parse silently returns a neighbouring
		// integer. Kept as-is because apps are configured against it; new
		// configuration should use id_string below.
		return info.ID, true
	case "id_string":
		return strconv.FormatInt(info.ID, 10), true
	case "tenant_id":
		return info.TenantID, true
	case "username":
		return zeroToNil(info.Username)
	case "email":
		return zeroToNil(info.Email)
	case "phone":
		return zeroToNil(info.Phone)
	case "display_name":
		return zeroToNil(info.DisplayName)
	case "avatar":
		return zeroToNil(info.Avatar)
	case "locale":
		return zeroToNil(info.Locale)
	case "updated_at":
		if info.UpdatedAt == 0 {
			return nil, false
		}
		return info.UpdatedAt, true
	case "status":
		return info.Status, true
	case "groups":
		return info.Groups, true
	}
	return nil, false
}

func zeroToNil(s string) (any, bool) {
	if s == "" {
		return nil, false
	}
	return s, true
}

// accessTokenClaimer is the ClaimsResolver capability that builds strict
// access-token claims. Optional so minimal test harnesses need not stub it; a
// JWT access token is refused when it is missing.
type accessTokenClaimer interface {
	AccessTokenClaims(ctx context.Context, userID, clientID string, scopes []string) (map[string]any, error)
}

var _ op.CanGetPrivateClaimsFromRequest = (*Storage)(nil)

// GetPrivateClaimsFromRequest implements op.CanGetPrivateClaimsFromRequest.
// zitadel calls it only when signing a JWT access token, never for an
// id_token — which is what makes token_use=access a reliable marker.
func (s *Storage) GetPrivateClaimsFromRequest(ctx context.Context, request op.TokenRequest, scopes []string) (map[string]any, error) {
	if _, ok := request.(*clientCredentialsRequest); ok {
		// No user behind it: nothing but the marker.
		return map[string]any{"token_use": "access"}, nil
	}
	claimer, ok := s.claims.(accessTokenClaimer)
	if !ok {
		return nil, fmt.Errorf("access token claims unavailable")
	}
	clientID, _, _, _ := getInfoFromRequest(request)
	out, err := claimer.AccessTokenClaims(ctx, request.GetSubject(), clientID, scopes)
	if err != nil || !boundToResource(request) {
		return out, err
	}
	// The scopes this resource declares were loaded by resourceForToken in
	// this same request. Missing means that check did not run: refuse rather
	// than mint a resource token without knowing its scopes.
	carrier, ok := request.(resourceScopeCarrier)
	if !ok {
		return nil, fmt.Errorf("resource token request carries no scope check")
	}
	declared, checked := carrier.resourceScopes()
	if !checked {
		return nil, fmt.Errorf("resource scopes not checked for this token")
	}
	if claim := resourceScopeClaim(request.GetScopes(), declared); claim != "" {
		out["scope"] = claim
	}
	return out, nil
}

// boundToResource reports whether a token request was authorized for an
// RFC 8707 resource.
func boundToResource(request op.TokenRequest) bool {
	switch r := request.(type) {
	case *authRequest:
		return r.ResourceID != 0
	case *refreshTokenRequest:
		return r.ResourceID != 0
	}
	return false
}
