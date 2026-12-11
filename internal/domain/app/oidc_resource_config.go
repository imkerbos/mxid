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
)

func init() {
	c := errcode.Code{HTTP: 400, Num: errcode.NumAppValidation}
	errcode.Bind(ErrBadResourceAllowlist, c)
	errcode.Bind(ErrBadResourceLifetime, c)
	errcode.Bind(ErrBadJWTAccessToken, c)
	errcode.Bind(ErrReservedClaimName, c)
	errcode.Bind(ErrResourceNeedsJWT, c)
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

// mapperReservedClaims are the claims a resource server relies on to tell an
// access token from an id_token, plus the registered JWT claims. groups and
// app_roles are not here: existing apps map them legitimately, and the engine
// overwrites both in access tokens regardless of mappers.
var mapperReservedClaims = []string{"token_use", "jti", "azp", "iss", "sub", "aud", "exp", "iat", "nbf", "client_id"}

const maxResourceAllowlist = 50

// validateOIDCResourceConfig checks the resource-related keys of cfg. tenantID
// is the app's tenant, 0 for a shared app.
func (s *Service) validateOIDCResourceConfig(ctx context.Context, protocol string, tenantID int64, cfg map[string]any) error {
	if protocol != ProtocolOIDC || cfg == nil {
		return nil
	}
	if v, ok := cfg["jwt_access_token"]; ok && v != nil {
		if _, isBool := v.(bool); !isBool {
			return ErrBadJWTAccessToken
		}
	}
	if v, ok := cfg["resource_access_token_lifetime"]; ok && v != nil {
		n, isNum := v.(float64)
		if !isNum || n != math.Trunc(n) || !resourceid.ValidTokenLifetime(int(n)) {
			return ErrBadResourceLifetime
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
	v, ok := cfg["resource_server_ids"]
	if !ok || v == nil {
		return nil
	}
	list, isList := v.([]any)
	if !isList || len(list) > maxResourceAllowlist {
		return ErrBadResourceAllowlist
	}
	if len(list) == 0 {
		return nil
	}
	ids := make([]string, 0, len(list))
	for _, e := range list {
		str, isStr := e.(string)
		if !isStr {
			return ErrBadResourceAllowlist
		}
		ids = append(ids, str)
	}
	if jwt, _ := cfg["jwt_access_token"].(bool); !jwt {
		return ErrResourceNeedsJWT
	}
	if s.allowlistValidator == nil {
		return ErrBadResourceAllowlist
	}
	if err := s.allowlistValidator(ctx, tenantID, ids); err != nil {
		if errors.Is(err, ErrAllowlistRejected) {
			return ErrBadResourceAllowlist
		}
		return fmt.Errorf("validate resource allowlist: %w", err)
	}
	return nil
}

func tenantOf(a *App) int64 {
	if a == nil || a.TenantID == nil {
		return 0
	}
	return *a.TenantID
}
