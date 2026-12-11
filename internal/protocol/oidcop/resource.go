package oidcop

// RFC 8707 resource indicators.
//
// zitadel parses neither authorize nor token requests for `resource` (only its
// token-exchange request has the field) and its decoder ignores unknown keys,
// so the parameter is captured off the raw request here, carried on the
// request context, and enforced in Storage — the same route idp_initiated
// takes. Enforcement deliberately does NOT happen in the HTTP wrapper: at that
// point the redirect_uri has not been validated, and answering an authorize
// request with a redirect from there would be an open redirect. Storage errors
// at authorize time go through op's TryErrorRedirect, after validation.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/imkerbos/mxid/internal/protocol/resolver"
	"github.com/imkerbos/mxid/pkg/dberr"
	"github.com/imkerbos/mxid/pkg/event"
	"github.com/imkerbos/mxid/pkg/resourceid"
)

// ResourceServerResolver loads registered resource servers by id.
type ResourceServerResolver interface {
	ResourceServersByIDs(ctx context.Context, ids []int64) ([]resolver.ResourceServer, error)
}

// ResourceUserResolver resolves the state of the user a resource-bound token
// is being issued to. tenantID feeds the app access-policy check.
type ResourceUserResolver interface {
	ResolveUserTenant(ctx context.Context, userID string) (tenantID int64, active bool, err error)
}

const maxResourceIdentifierLen = resourceid.MaxLen

// maxProtocolFormBody caps the form body the resource wrapper buffers on
// /authorize and /token. The largest legitimate body is a private_key_jwt
// client_assertion, a few KiB.
const maxProtocolFormBody = 64 << 10

// grantedResource is a resource that passed every check for one request.
type grantedResource struct {
	ID         int64
	Identifier string
	Name       string
	// Scopes the resource declares at the time of the check.
	Scopes []string
}

type resourceParamsCtxKey struct{}

func contextWithResourceParams(ctx context.Context, values []string) context.Context {
	return context.WithValue(ctx, resourceParamsCtxKey{}, values)
}

// resourceParamsFromContext returns every `resource` value the request carried,
// query and body together.
func resourceParamsFromContext(ctx context.Context) []string {
	v, _ := ctx.Value(resourceParamsCtxKey{}).([]string)
	return v
}

// withResourceIndicator captures `resource` from /authorize and /token. Both
// the query and an urlencoded body are read because op reads both (r.Form),
// and a value present in only one of them must still be counted: a client
// sending two resources split across query and body is asking for two.
func withResourceIndicator(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/authorize" && r.URL.Path != "/token" {
			next.ServeHTTP(w, r)
			return
		}
		values := append([]string(nil), r.URL.Query()["resource"]...)
		if r.Method == http.MethodPost && r.Body != nil && isURLEncodedForm(r) {
			r.Body = http.MaxBytesReader(w, r.Body, maxProtocolFormBody)
			buf, err := io.ReadAll(r.Body)
			_ = r.Body.Close()
			if err != nil {
				writeProtocolError(w, http.StatusRequestEntityTooLarge, "invalid_request", "request body too large")
				return
			}
			// Restore for op and the token rate limiter, which read it again.
			r.Body = io.NopCloser(bytes.NewReader(buf))
			if form, err := url.ParseQuery(string(buf)); err == nil {
				values = append(values, form["resource"]...)
			}
		}
		if len(values) > 0 {
			r = r.WithContext(contextWithResourceParams(r.Context(), values))
		}
		next.ServeHTTP(w, r)
	})
}

func isURLEncodedForm(r *http.Request) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && mt == "application/x-www-form-urlencoded"
}

func writeProtocolError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"error":"` + code + `","error_description":"` + desc + `"}`))
}

func validResourceIdentifier(s string) bool { return resourceid.Valid(s) }

// errInvalidTarget is the one answer for every refusal. The specific reason is
// audited, never returned.
func errInvalidTarget() *oidc.Error {
	return oidc.ErrInvalidTarget().WithDescription("the requested resource is not available to this client")
}

// WithResourceServers enables resource indicators. Without it, a client with
// an allowlist is refused every resource (fail closed); clients without one
// are unaffected either way.
func (s *Storage) WithResourceServers(resources ResourceServerResolver, access AccessChecker, users ResourceUserResolver) *Storage {
	s.resources = resources
	s.access = access
	s.resourceUsers = users
	return s
}

// resourceClient resolves the concrete client. A client that is not ours (or
// cannot be resolved) has no resource configuration, so the caller treats it
// as "no resources" — op's own client validation rejects it independently.
func (s *Storage) resourceClient(ctx context.Context, clientID string) *oidcClient {
	if s.clients == nil {
		return nil
	}
	c, err := s.clients.ClientByID(ctx, clientID)
	if err != nil || c == nil {
		return nil
	}
	oc, _ := c.(*oidcClient)
	return oc
}

// resourceForAuthorize decides the resource of a new authorization request.
// nil, nil means "no resource": either none was asked for, or the client has
// no allowlist, in which case the parameter is ignored exactly as before this
// feature existed and the token keeps aud=client_id (a resource server
// checking aud rejects it, so ignoring is the safe direction).
func (s *Storage) resourceForAuthorize(ctx context.Context, clientID string) (*grantedResource, error) {
	ctx = context.WithValue(ctx, authorizeStageKey{}, true)
	raw := resourceParamsFromContext(ctx)
	if len(raw) == 0 {
		return nil, nil
	}
	client := s.resourceClient(ctx, clientID)
	if client == nil || !client.resourcesEnabled() {
		return nil, nil
	}
	if len(raw) != 1 {
		return nil, s.denyResource(ctx, client, raw[0], "", "multiple_resources")
	}
	return s.checkResource(ctx, client, raw[0], 0, "")
}

// resourceForToken re-validates the resource of a token being minted (code
// exchange, refresh, client_credentials) and returns the access-token lifetime
// to use. Everything is checked again rather than trusted from the
// authorization step: a resource disabled, removed from the allowlist, or a
// user removed from the app between authorize and exchange — or at any point
// in a refresh chain's 30 days — must stop issuance now.
func (s *Storage) resourceForToken(ctx context.Context, request op.TokenRequest) (*grantedResource, time.Duration, error) {
	var (
		clientID, granted, userID string
		grantedID                 int64
	)
	switch r := request.(type) {
	case *authRequest:
		clientID, granted, grantedID, userID = r.ClientID, r.Resource, r.ResourceID, r.UserID
	case *refreshTokenRequest:
		clientID, granted, grantedID, userID = r.ClientID, r.Resource, r.ResourceID, r.UserID
	case *clientCredentialsRequest:
		clientID = r.clientID
	default:
		clientID, _, _, _ = getInfoFromRequest(request)
	}
	raw := resourceParamsFromContext(ctx)

	if granted == "" {
		client := s.resourceClient(ctx, clientID)
		if client == nil || !client.resourcesEnabled() {
			return nil, s.cfg.AccessTokenLifetime, nil
		}
		if len(raw) == 0 {
			// A resource client's tokens are JWTs even without a resource
			// (aud=client_id), and a JWT cannot be revoked: same short cap.
			lifetime, err := client.resourceTokenLifetime()
			if err != nil {
				return nil, 0, s.denyResource(ctx, client, "", userID, "bad_lifetime")
			}
			narrowTokenScopes(request, client, nil)
			return nil, min(lifetime, s.cfg.AccessTokenLifetime), nil
		}
		// A resource first named at the token endpoint was never authorized
		// (and client_credentials resources are out of scope): refusing is
		// what stops a refresh from widening a grant.
		return nil, 0, s.denyResource(ctx, client, raw[0], userID, "not_authorized")
	}

	client := s.resourceClient(ctx, clientID)
	if client == nil {
		return nil, 0, errInvalidTarget()
	}
	if len(raw) > 1 || (len(raw) == 1 && !resourceid.Equal(raw[0], granted)) {
		return nil, 0, s.denyResource(ctx, client, raw[0], userID, "resource_mismatch")
	}
	if !client.resourcesEnabled() {
		return nil, 0, s.denyResource(ctx, client, granted, userID, "allowlist_cleared")
	}
	res, err := s.checkResource(ctx, client, granted, grantedID, userID)
	if err != nil {
		return nil, 0, err
	}
	lifetime, err := client.resourceTokenLifetime()
	if err != nil {
		return nil, 0, s.denyResource(ctx, client, granted, userID, "bad_lifetime")
	}
	narrowTokenScopes(request, client, res)
	return res, lifetime, nil
}

// resourceScopeCarrier is a token request that can hold the scopes its
// resource declares, for the access-token claims built later in the same
// token request (GetPrivateClaimsFromRequest). Never persisted.
type resourceScopeCarrier interface {
	setResourceScopes([]string)
	resourceScopes() ([]string, bool)
}

// narrowTokenScopes recomputes a token request's scopes from what the client
// and the resource allow now, so a scope removed from the registry between
// authorization and exchange — or anywhere in a refresh chain — stops being
// issued. Only the request is narrowed: a refresh token keeps its recorded
// scopes, so a scope removed and declared again is issued again, the same way
// a disabled resource comes back when it is enabled.
func narrowTokenScopes(request op.TokenRequest, client *oidcClient, res *grantedResource) {
	switch r := request.(type) {
	case *authRequest:
		r.Scopes = narrowScopes(client, r.Scopes, res)
	case *refreshTokenRequest:
		r.Scopes = narrowScopes(client, r.Scopes, res)
	}
	if c, ok := request.(resourceScopeCarrier); ok && res != nil {
		declared := res.Scopes
		if declared == nil {
			declared = []string{}
		}
		c.setResourceScopes(declared)
	}
}

// resourceScopeClaim is the `scope` claim (RFC 9068 §2.2.3) of a token bound
// to a resource: the granted scopes the resource declares, space-separated.
// "" when there are none, and then the claim is left out, so a resource that
// declares no scopes gets the same token as before scopes existed.
func resourceScopeClaim(granted, declared []string) string {
	out := make([]string, 0, len(granted))
	for _, s := range granted {
		if slices.Contains(declared, s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return strings.Join(out, " ")
}

// checkResource runs every condition for issuing a token for identifier.
// wantID pins the registry row granted earlier (0 at authorize time). userID
// is empty before the user has logged in; once known, the app access policy
// is re-run — refresh otherwise never consults it again.
func (s *Storage) checkResource(ctx context.Context, client *oidcClient, identifier string, wantID int64, userID string) (*grantedResource, error) {
	if !validResourceIdentifier(identifier) {
		return nil, s.denyResource(ctx, client, identifier, userID, "malformed")
	}
	if s.resources == nil {
		return nil, s.denyResource(ctx, client, identifier, userID, "not_configured")
	}
	// Shared apps (no tenant) cannot hold resources: a resource belongs to a
	// tenant and there is no tenant to match.
	if client.app.TenantID == 0 {
		return nil, s.denyResource(ctx, client, identifier, userID, "shared_app")
	}
	ids, err := client.resourceServerIDs()
	if err != nil {
		return nil, s.denyResource(ctx, client, identifier, userID, "bad_allowlist")
	}
	rows, err := s.resources.ResourceServersByIDs(ctx, ids)
	if err != nil {
		return nil, s.denyResource(ctx, client, identifier, userID, "lookup_failed")
	}
	var match *resolver.ResourceServer
	for i := range rows {
		// Scheme and host compare case-insensitively (MCP clients may send
		// either); everything issued downstream uses match.Identifier.
		if resourceid.Equal(rows[i].Identifier, identifier) && (wantID == 0 || rows[i].ID == wantID) {
			match = &rows[i]
			break
		}
	}
	switch {
	case match == nil:
		return nil, s.denyResource(ctx, client, identifier, userID, "not_allowed")
	case !match.Enabled:
		return nil, s.denyResource(ctx, client, identifier, userID, "disabled")
	case match.TenantID != client.app.TenantID:
		return nil, s.denyResource(ctx, client, identifier, userID, "tenant_mismatch")
	}
	// A token whose aud equals some client's id could be introspected by that
	// client (SetIntrospectionFromToken trusts aud). Registration refuses such
	// identifiers; this catches one created afterwards.
	switch c, err := s.clients.ClientByID(ctx, match.Identifier); {
	case err == nil && c != nil:
		return nil, s.denyResource(ctx, client, identifier, userID, "collides_with_client")
	case err != nil && !dberr.IsNotFound(err):
		// Unknown outcome — including an app that exists but is disabled,
		// which could be re-enabled. Refuse rather than guess.
		return nil, s.denyResource(ctx, client, identifier, userID, "client_lookup_failed")
	}
	if userID != "" {
		if reason := s.checkResourceUser(ctx, client, userID); reason != "" {
			return nil, s.denyResource(ctx, client, identifier, userID, reason)
		}
	}
	return &grantedResource{ID: match.ID, Identifier: match.Identifier, Name: match.Name, Scopes: match.Scopes}, nil
}

// checkResourceUser re-runs the user-state and access-policy checks; returns a
// denial reason, or "" when allowed. Fails closed on every error.
func (s *Storage) checkResourceUser(ctx context.Context, client *oidcClient, userID string) string {
	if s.resourceUsers == nil || s.access == nil {
		return "user_check_unavailable"
	}
	uid, err := strconv.ParseInt(userID, 10, 64)
	if err != nil {
		return "bad_subject"
	}
	tenantID, active, err := s.resourceUsers.ResolveUserTenant(ctx, userID)
	if err != nil {
		return "user_lookup_failed"
	}
	if !active {
		return "user_inactive"
	}
	allowed, _, err := s.access.CheckAppAccess(ctx, uid, client.app.ID, tenantID)
	if err != nil {
		return "access_check_failed"
	}
	if !allowed {
		return "access_denied"
	}
	return ""
}

// denyResource audits a refusal and returns the generic invalid_target.
func (s *Storage) denyResource(ctx context.Context, client *oidcClient, identifier, userID, reason string) *oidc.Error {
	if s.events != nil && s.auditAuthorizeDenial(ctx, client) {
		if len(identifier) > maxResourceIdentifierLen {
			identifier = identifier[:maxResourceIdentifierLen]
		}
		payload := map[string]any{
			"resource": identifier,
			"reason":   reason,
		}
		if client != nil {
			payload["client_id"] = client.app.ClientID
			payload["app_id"] = client.app.ID
			if client.app.TenantID != 0 {
				payload["tenant_id"] = client.app.TenantID
			}
		}
		if userID != "" {
			payload["user_id"] = userID
		}
		s.events.Publish(ctx, event.Event{Type: event.OIDCResourceDenied, Payload: payload})
	}
	return errInvalidTarget()
}

type authorizeStageKey struct{}

// resourceDenyWindow bounds how often an /authorize refusal is audited.
const resourceDenyWindow = time.Minute

// auditAuthorizeDenial reports whether this refusal goes to the audit log.
// /authorize takes no client authentication, so anyone holding a client_id
// could grow the append-only audit chain one entry per request; there, one
// entry per client per window is kept. Refusals at the token endpoint (a code
// or refresh token is required) are always audited. A Redis error audits:
// losing the record is worse than an extra row.
func (s *Storage) auditAuthorizeDenial(ctx context.Context, client *oidcClient) bool {
	if on, _ := ctx.Value(authorizeStageKey{}).(bool); !on || s.rdb == nil || client == nil {
		return true
	}
	bucket := time.Now().Unix() / int64(resourceDenyWindow.Seconds())
	key := fmt.Sprintf("mxid:oidc:resdeny:%s:%d", client.app.ClientID, bucket)
	pipe := s.rdb.Pipeline()
	incr := pipe.Incr(ctx, key)
	pipe.Expire(ctx, key, resourceDenyWindow+time.Minute)
	if _, err := pipe.Exec(ctx); err != nil {
		return true
	}
	return incr.Val() == 1
}
