package app

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"

	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/resourceid"
)

// RFC 8707 resource settings in an OIDC app's protocol_config. The engine
// re-checks all of them at issuance and refuses on anything malformed; these
// checks exist so a bad value is rejected where the operator can see why,
// instead of surfacing later as an unexplained invalid_target.

var (
	ErrBadResourceAllowlist = errors.New("resource_server_ids must list resource servers of this app's tenant (shared apps cannot hold any)")
	ErrBadResourceLifetime  = fmt.Errorf("resource_access_token_lifetime must be 0 (default) or %d-%d seconds", resourceid.TokenLifetimeMin, resourceid.TokenLifetimeMax)
	ErrBadJWTAccessToken    = errors.New("jwt_access_token must be true or false")
	ErrReservedClaimName    = errors.New("claim_mappers may not emit token_use, jti, azp, iss, sub, aud, exp, iat, nbf or client_id")
	// An opaque token bound to a resource is unusable: introspection answers
	// only a client named in aud, and aud is the resource.
	ErrResourceNeedsJWT = errors.New("resource_server_ids requires jwt_access_token to be true")
	// Token exchange (RFC 8693): the resources whose tokens may be exchanged.
	ErrBadExchangeSubjects = errors.New("exchange_subject_resource_ids must list resource servers of this app's tenant (shared apps cannot hold any)")
	ErrBadTokenExchange    = errors.New("token_exchange_enabled must be true or false")
	// The engine reads exchange credentials from HTTP Basic only, and an
	// exchange needs somewhere to exchange from and to.
	ErrTokenExchangeNeeds = errors.New("token_exchange_enabled requires token_endpoint_auth_method client_secret_basic, resource_server_ids and exchange_subject_resource_ids")
	// Each key a scope of an exchange_subject_resource_ids resource, each value
	// a list of scopes of resource_server_ids resources.
	ErrBadExchangeScopeMap = fmt.Errorf("exchange_scope_map must map scopes of exchange_subject_resource_ids to lists of scopes of resource_server_ids (at most %d entries of %d scopes)", maxExchangeScopeMap, maxExchangeScopeTargets)
	// Extra addresses a logout may land on, matched exactly by the engine.
	ErrBadPostLogoutURIs = fmt.Errorf("post_logout_redirect_uris must list at most %d absolute http(s) URLs without credentials or fragment, each at most %d characters", maxPostLogoutURIs, resourceid.MaxLen)
)

const (
	maxExchangeScopeMap     = 32
	maxExchangeScopeTargets = 8
	maxPostLogoutURIs       = 20
)

func init() {
	// Each its own localized code: the console shows a translated sentence,
	// not the English text above.
	bind := func(err error, num int) { errcode.Bind(err, errcode.Code{HTTP: 400, Num: num}) }
	bind(ErrBadResourceAllowlist, errcode.NumResourceAllowlistInvalid)
	bind(ErrBadResourceLifetime, errcode.NumResourceLifetimeInvalid)
	bind(ErrBadJWTAccessToken, errcode.NumJWTAccessTokenInvalid)
	bind(ErrReservedClaimName, errcode.NumReservedClaimName)
	bind(ErrResourceNeedsJWT, errcode.NumResourceNeedsJWT)
	bind(ErrBadExchangeSubjects, errcode.NumExchangeSubjectsInvalid)
	bind(ErrBadTokenExchange, errcode.NumTokenExchangeInvalid)
	bind(ErrTokenExchangeNeeds, errcode.NumTokenExchangeNeeds)
	bind(ErrBadExchangeScopeMap, errcode.NumExchangeScopeMapInvalid)
	bind(ErrBadPostLogoutURIs, errcode.NumInvalidInput)
}

// The translated sentences cannot know these limits, so the refusal carries
// them as the localization detail.
func badResourceLifetime() error {
	return errcode.WithDetail(ErrBadResourceLifetime,
		fmt.Sprintf("%d-%d", resourceid.TokenLifetimeMin, resourceid.TokenLifetimeMax))
}

func badExchangeScopeMap() error {
	return errcode.WithDetail(ErrBadExchangeScopeMap,
		fmt.Sprintf("%d/%d", maxExchangeScopeMap, maxExchangeScopeTargets))
}

// ErrAllowlistRejected is what an AllowlistValidator returns for ids that do
// not resolve; any other error is treated as an internal failure.
var ErrAllowlistRejected = errors.New("allowlist rejected")

// AllowlistValidator checks resource_server_ids against the registry for the
// given tenant (0 = shared app).
type AllowlistValidator func(ctx context.Context, tenantID int64, ids []string) error

// SetResourceAllowlistValidator injects the registry check. Without it, any
// non-empty resource_server_ids is refused (fail closed).
func (s *Service) SetResourceAllowlistValidator(v AllowlistValidator) {
	s.allowlistValidator = v
}

// DeclaredScopesLister returns the scope names the given resource servers of
// the tenant declare. The ids have already passed the AllowlistValidator.
type DeclaredScopesLister func(ctx context.Context, tenantID int64, ids []string) ([]string, error)

// SetDeclaredScopesLister injects the scope lookup. Without it, any non-empty
// exchange_scope_map is refused (fail closed).
func (s *Service) SetDeclaredScopesLister(v DeclaredScopesLister) {
	s.declaredScopes = v
}

// mapperReservedClaims are the claims a resource server relies on to tell an
// access token from an id_token, plus the registered JWT claims. groups and
// app_roles are not here: existing apps map them legitimately, and the engine
// overwrites both in access tokens regardless of mappers.
var mapperReservedClaims = []string{"token_use", "jti", "azp", "iss", "sub", "aud", "exp", "iat", "nbf", "client_id"}

const maxResourceAllowlist = 50

// validateOIDCResourceConfig checks the resource-related keys of cfg and
// post_logout_redirect_uris. tenantID is the app's tenant, 0 for a shared app.
func (s *Service) validateOIDCResourceConfig(ctx context.Context, protocol string, tenantID int64, cfg map[string]any) error {
	if protocol != ProtocolOIDC || cfg == nil {
		return nil
	}
	if !validPostLogoutURIs(cfg["post_logout_redirect_uris"]) {
		return ErrBadPostLogoutURIs
	}
	if v, ok := cfg["jwt_access_token"]; ok && v != nil {
		if _, isBool := v.(bool); !isBool {
			return ErrBadJWTAccessToken
		}
	}
	if v, ok := cfg["resource_access_token_lifetime"]; ok && v != nil {
		n, isNum := v.(float64)
		if !isNum || n != math.Trunc(n) || !resourceid.ValidTokenLifetime(int(n)) {
			return badResourceLifetime()
		}
	}
	if v, ok := cfg["claim_mappers"]; ok && v != nil {
		if list, isList := v.([]any); isList {
			for _, m := range list {
				mm, _ := m.(map[string]any)
				if name, _ := mm["claim"].(string); slices.Contains(mapperReservedClaims, name) {
					return ErrReservedClaimName
				}
			}
		}
	}
	targets, err := s.validateResourceIDs(ctx, tenantID, cfg["resource_server_ids"], ErrBadResourceAllowlist)
	if err != nil {
		return err
	}
	if len(targets) > 0 {
		if jwt, _ := cfg["jwt_access_token"].(bool); !jwt {
			return ErrResourceNeedsJWT
		}
	}
	subjects, err := s.validateResourceIDs(ctx, tenantID, cfg["exchange_subject_resource_ids"], ErrBadExchangeSubjects)
	if err != nil {
		return err
	}
	exchange := false
	if v, ok := cfg["token_exchange_enabled"]; ok && v != nil {
		b, isBool := v.(bool)
		if !isBool {
			return ErrBadTokenExchange
		}
		exchange = b
	}
	if exchange {
		if method, _ := cfg["token_endpoint_auth_method"].(string); method != "client_secret_basic" || len(targets) == 0 || len(subjects) == 0 {
			return ErrTokenExchangeNeeds
		}
	}
	return s.validateExchangeScopeMap(ctx, tenantID, cfg["exchange_scope_map"], subjects, targets)
}

// validPostLogoutURIs checks the shape only. resourceid.Valid is the same rule
// the engine applies when it reads the list.
func validPostLogoutURIs(v any) bool {
	if v == nil {
		return true
	}
	list, isList := v.([]any)
	if !isList || len(list) > maxPostLogoutURIs {
		return false
	}
	for _, e := range list {
		if uri, _ := e.(string); !resourceid.Valid(uri) {
			return false
		}
	}
	return true
}

// validateExchangeScopeMap checks exchange_scope_map against the scopes the
// subject and target resources declare today. The engine re-checks both
// sides at every exchange, so a scope withdrawn later only stops mapping.
func (s *Service) validateExchangeScopeMap(ctx context.Context, tenantID int64, v any, subjects, targets []string) error {
	if v == nil {
		return nil
	}
	m, isMap := v.(map[string]any)
	if !isMap || len(m) > maxExchangeScopeMap {
		return badExchangeScopeMap()
	}
	if len(m) == 0 {
		return nil
	}
	if s.declaredScopes == nil {
		return badExchangeScopeMap()
	}
	from, err := s.declaredScopes(ctx, tenantID, subjects)
	if err != nil {
		return fmt.Errorf("list subject resource scopes: %w", err)
	}
	to, err := s.declaredScopes(ctx, tenantID, targets)
	if err != nil {
		return fmt.Errorf("list target resource scopes: %w", err)
	}
	for key, val := range m {
		list, isList := val.([]any)
		if !slices.Contains(from, key) || !isList || len(list) == 0 || len(list) > maxExchangeScopeTargets {
			return badExchangeScopeMap()
		}
		for _, e := range list {
			name, isStr := e.(string)
			if !isStr || !slices.Contains(to, name) {
				return badExchangeScopeMap()
			}
		}
	}
	return nil
}

// validateResourceIDs checks one list of resource server ids (absent or
// empty is fine) and returns the ids. bad is the error for a list the
// admin has to correct.
func (s *Service) validateResourceIDs(ctx context.Context, tenantID int64, v any, bad error) ([]string, error) {
	if v == nil {
		return nil, nil
	}
	list, isList := v.([]any)
	if !isList || len(list) > maxResourceAllowlist {
		return nil, bad
	}
	if len(list) == 0 {
		return nil, nil
	}
	ids := make([]string, 0, len(list))
	for _, e := range list {
		str, isStr := e.(string)
		if !isStr {
			return nil, bad
		}
		ids = append(ids, str)
	}
	if s.allowlistValidator == nil {
		return nil, bad
	}
	if err := s.allowlistValidator(ctx, tenantID, ids); err != nil {
		if errors.Is(err, ErrAllowlistRejected) {
			return nil, bad
		}
		return nil, fmt.Errorf("validate resource allowlist: %w", err)
	}
	return ids, nil
}

func tenantOf(a *App) int64 {
	if a == nil || a.TenantID == nil {
		return 0
	}
	return *a.TenantID
}
