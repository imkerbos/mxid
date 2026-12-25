package oidcop

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"golang.org/x/crypto/bcrypt"

	"github.com/imkerbos/mxid/internal/protocol/resolver"
	"github.com/imkerbos/mxid/pkg/resourceid"
)

// clientConfig is the OIDC slice of an app's protocol_config JSONB. Kept local
// to oidcop (a copy of the fields we need) so this package does not depend on
// the hand-rolled internal/protocol/oidc package that P7 retires.
type clientConfig struct {
	GrantTypes    []string `json:"grant_types"`
	ResponseTypes []string `json:"response_types"`
	Scopes        []string `json:"scopes"`
	PKCERequired  bool     `json:"pkce_required"`
	// The canonical spelling is the OIDC registration metadata name
	// (token_endpoint_auth_method / id_token_lifetime), which is what the
	// console writes, what the onboarding templates carry and what discovery
	// advertises. The engine used to read token_endpoint_auth_mode and
	// id_token_ttl instead: close enough to look right in review, different
	// enough that the value never arrived. A public client configured with
	// "none" silently fell through to the client_secret_post default and was
	// rejected with invalid_client — a working configuration that could not
	// work. legacy* keeps reading the old spellings so apps whose
	// protocol_config still carries them keep their settings.
	IDTokenTTL            int           `json:"id_token_lifetime"`
	LegacyIDTokenTTL      int           `json:"id_token_ttl"`
	TokenEndpointAuthMode string        `json:"token_endpoint_auth_method"`
	LegacyAuthMode        string        `json:"token_endpoint_auth_mode"`
	JWKS                  string        `json:"jwks"`
	JWKSURI               string        `json:"jwks_uri"`
	ClaimMappers          []claimMapper `json:"claim_mappers"`
	// IDTokenUserinfoClaims puts the identity claims (email, name, phone,
	// locale, …) into the id_token in addition to serving them from the
	// userinfo endpoint. Off by default because the spec prefers the smaller
	// token and every conformant RP can fetch userinfo.
	//
	// It exists because plenty of real relying parties never call userinfo:
	// Atlassian's Confluence OIDC plugin reads the id_token only, and its
	// just-in-time provisioning fails with "Claim [email] could not be found"
	// against an otherwise perfectly valid login. Such an RP has no setting to
	// fix on its side, so the IdP has to meet it where it is.
	//
	// Enable it per app rather than globally: it widens what a leaked id_token
	// discloses, so an app should only carry the extra claims when its RP
	// actually needs them.
	IDTokenUserinfoClaims bool `json:"id_token_userinfo_claims"`
	// RateLimitPerMin overrides the IdP-wide default token-endpoint rate limit
	// (see ratelimit.go's defaultTokenRateLimitPerMin) for this client. Same
	// field name/shape as the hand-rolled engine's oidc.Config.RateLimitPerMin
	// so a client's configured limit carries over unchanged across engines.
	RateLimitPerMin int `json:"rate_limit_per_min"`
	// PostLogoutRedirectURIs are registered in addition to the app's logout_url.
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris"`

	// RFC 8707 resource indicators. All three are read only when a request
	// actually names a resource this client is allowed (see resource.go), so an
	// app that never configures them cannot change behaviour because of them.
	//
	// ResourceServerIDs are decimal strings, not JSON numbers: snowflake ids
	// exceed 2^53 and the console would round them in JavaScript. Ids, not
	// identifiers, so a resource deleted and re-registered under the same URI
	// does not silently inherit the old grants.
	ResourceServerIDs []string `json:"resource_server_ids"`
	// JWTAccessToken issues self-contained JWT access tokens. Only honoured
	// together with ResourceServerIDs: a JWT access token cannot be revoked at
	// the resource server, so it is reserved for the short-lived,
	// resource-bound case.
	JWTAccessToken bool `json:"jwt_access_token"`
	// ResourceAccessTokenLifetime (seconds) applies to resource-bound tokens
	// only. Deliberately not access_token_lifetime: the console has written
	// that key (3600) into every app it ever created while the engine ignored
	// it, so reading it now would quietly stretch every existing app's tokens.
	ResourceAccessTokenLifetime int `json:"resource_access_token_lifetime"`

	// RFC 8693 token exchange (token_exchange.go). A client with it enabled
	// (an MCP gateway) may trade a user's access token bound to one of
	// ExchangeSubjectResourceIDs for a token bound to one of
	// ResourceServerIDs, carrying the same user. Decimal strings, as above.
	TokenExchangeEnabled       bool     `json:"token_exchange_enabled"`
	ExchangeSubjectResourceIDs []string `json:"exchange_subject_resource_ids"`
	// ExchangeScopeMap maps a scope of a subject resource to the target
	// scopes it may become. Scope names are unique per tenant, so the two
	// sides can never share a name; without a mapping an exchanged token
	// carries no scope.
	ExchangeScopeMap map[string][]string `json:"exchange_scope_map"`
}

const (
	resourceTokenLifetimeMin     = resourceid.TokenLifetimeMin
	resourceTokenLifetimeDefault = resourceid.TokenLifetimeDefault
)

// ConfigShape is a value of the type protocol_config is read into, for the app
// domain to learn its keys from.
func ConfigShape() any { return clientConfig{} }

// claimMapper is one declarative per-app claim projection (Keycloak "mapper" /
// Auth0 "rule" equivalent): emit Claim from the dotted identity Source, gated by
// Scope ("" or "*" = always).
type claimMapper struct {
	Claim  string `json:"claim"`
	Source string `json:"source"`
	Scope  string `json:"scope"`
}

// defaultIDTokenTTLSeconds is the fallback id_token lifetime (1 hour).
const defaultIDTokenTTLSeconds = 3600

func parseClientConfig(raw json.RawMessage) clientConfig {
	cfg := clientConfig{
		GrantTypes:    []string{"authorization_code", "refresh_token"},
		ResponseTypes: []string{"code"},
		Scopes:        []string{"openid", "profile", "email"},
	}
	// Neither default is seeded before the decode: pre-seeding makes "the app
	// explicitly chose client_secret_post" indistinguishable from "the app said
	// nothing", and the legacy-key fallback below needs to tell them apart.
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &cfg)
	}
	// Canonical key wins; the legacy one only fills a gap it left.
	if cfg.TokenEndpointAuthMode == "" {
		cfg.TokenEndpointAuthMode = cfg.LegacyAuthMode
	}
	if cfg.TokenEndpointAuthMode == "" {
		cfg.TokenEndpointAuthMode = "client_secret_post"
	}
	if cfg.IDTokenTTL <= 0 {
		cfg.IDTokenTTL = cfg.LegacyIDTokenTTL
	}
	if cfg.IDTokenTTL <= 0 {
		cfg.IDTokenTTL = defaultIDTokenTTLSeconds
	}
	return cfg
}

// oidcClient adapts a resolved MXID app into op.Client.
type oidcClient struct {
	app      *resolver.AppConfig
	cfg      clientConfig
	loginURL func(authRequestID string) string
	// md is the client's metadata document when its client_id is a URL
	// (cimd.go). It, not the app record, supplies what the client owns:
	// redirect URIs, auth method, keys.
	md *clientMetadata
}

var _ op.Client = (*oidcClient)(nil)

func (c *oidcClient) GetID() string { return c.app.ClientID }
func (c *oidcClient) RedirectURIs() []string {
	if c.md != nil {
		return c.md.RedirectURIs
	}
	return c.app.RedirectURIs
}
func (c *oidcClient) LoginURL(id string) string { return c.loginURL(id) }
func (c *oidcClient) DevMode() bool             { return false }
func (c *oidcClient) ClockSkew() time.Duration  { return 0 }

func (c *oidcClient) PostLogoutRedirectURIs() []string {
	var out []string
	if c.app.LogoutURL != "" {
		out = append(out, c.app.LogoutURL)
	}
	for _, uri := range c.cfg.PostLogoutRedirectURIs {
		// Checked again because a value stored before the key had a meaning was
		// never validated.
		if resourceid.Valid(uri) {
			out = append(out, uri)
		}
	}
	return out
}

func (c *oidcClient) ApplicationType() op.ApplicationType {
	if c.md != nil {
		// Its redirect URIs are https or loopback http (cimd.go), which op
		// accepts for a native client, with the loopback port left free.
		return op.ApplicationTypeNative
	}
	switch c.app.ClientType {
	case "spa":
		return op.ApplicationTypeUserAgent
	case "native":
		return op.ApplicationTypeNative
	default: // web_app, m2m
		return op.ApplicationTypeWeb
	}
}

func (c *oidcClient) AuthMethod() oidc.AuthMethod {
	if c.md != nil {
		if c.md.AuthMethod == "private_key_jwt" {
			return oidc.AuthMethodPrivateKeyJWT
		}
		return oidc.AuthMethodNone
	}
	switch c.cfg.TokenEndpointAuthMode {
	case "client_secret_basic":
		return oidc.AuthMethodBasic
	case "none":
		return oidc.AuthMethodNone
	case "private_key_jwt":
		return oidc.AuthMethodPrivateKeyJWT
	default: // client_secret_post, client_secret_jwt (bcrypt-stored → treated as post)
		return oidc.AuthMethodPost
	}
}

// ResponseTypes: WS6-B drops implicit per the OAuth 2.1 migration decision
// (hybrid is deferred, not built). This engine only ever offers the
// authorization code flow (+PKCE) — "code" is returned unconditionally,
// ignoring cfg.ResponseTypes, so a pre-migration app record (or a stray admin
// edit) storing "id_token"/"token id_token" in protocol_config cannot
// re-enable implicit purely through configuration. op's authorize validation
// (ValidateAuthReqResponseType) rejects any response_type not in this list.
func (c *oidcClient) ResponseTypes() []oidc.ResponseType {
	return []oidc.ResponseType{oidc.ResponseTypeCode}
}

func (c *oidcClient) GrantTypes() []oidc.GrantType {
	out := make([]oidc.GrantType, 0, len(c.cfg.GrantTypes)+1)
	for _, gt := range c.cfg.GrantTypes {
		// A metadata client gets what both the app and its document allow.
		if c.md != nil && !slices.Contains(c.md.GrantTypes, gt) {
			continue
		}
		// Token exchange is granted by token_exchange_enabled alone.
		if gt == string(oidc.GrantTypeTokenExchange) {
			continue
		}
		out = append(out, oidc.GrantType(gt))
	}
	if c.exchangeEnabled() {
		out = append(out, oidc.GrantTypeTokenExchange)
	}
	return out
}

// AccessTokenType is opaque (revocable and introspectable via our Redis store)
// unless the client is configured for resource-bound JWT access tokens.
func (c *oidcClient) AccessTokenType() op.AccessTokenType {
	if c.cfg.JWTAccessToken && c.resourcesEnabled() {
		return op.AccessTokenTypeJWT
	}
	return op.AccessTokenTypeBearer
}

// IDTokenLifetime is capped at the resource token lifetime for a client that
// can obtain resource-bound tokens. zitadel signs the id_token from the same
// request as the access token, so its aud also carries the resource; a gateway
// that confused the two would otherwise accept an id_token living far longer
// than the access token it was meant to be.
func (c *oidcClient) IDTokenLifetime() time.Duration {
	d := time.Hour
	if c.cfg.IDTokenTTL > 0 {
		d = time.Duration(c.cfg.IDTokenTTL) * time.Second
	}
	if c.resourcesEnabled() {
		limit, err := c.resourceTokenLifetime()
		if err != nil {
			limit = resourceTokenLifetimeMin * time.Second
		}
		d = min(d, limit)
	}
	return d
}

// resourcesEnabled reports whether this client may request any resource.
func (c *oidcClient) resourcesEnabled() bool { return len(c.cfg.ResourceServerIDs) > 0 }

// resourceServerIDs parses the allowlist. Any malformed entry fails the whole
// list rather than being skipped: a typo must not narrow the list into
// something the operator did not write.
func (c *oidcClient) resourceServerIDs() ([]int64, error) {
	return parseResourceIDs("resource_server_ids", c.cfg.ResourceServerIDs)
}

// exchangeEnabled reports whether this client may use the token-exchange
// grant. zitadel authenticates an exchange by HTTP Basic whatever the app's
// configured method, so the app must be configured for exactly that; the
// console enforces it on save and this repeats it. A client registered by
// metadata document never may: it has no secret.
func (c *oidcClient) exchangeEnabled() bool {
	return c.cfg.TokenExchangeEnabled && c.md == nil && c.cfg.TokenEndpointAuthMode == "client_secret_basic"
}

// exchangeSubjectIDs parses the resources whose tokens this client may
// exchange, with the same rules as resourceServerIDs.
func (c *oidcClient) exchangeSubjectIDs() ([]int64, error) {
	return parseResourceIDs("exchange_subject_resource_ids", c.cfg.ExchangeSubjectResourceIDs)
}

func parseResourceIDs(key string, raw []string) ([]int64, error) {
	out := make([]int64, 0, len(raw))
	for _, s := range raw {
		id, err := strconv.ParseInt(s, 10, 64)
		// Canonical form only: "09001" parses to the same id, but the
		// registry's delete guard matches the stored string.
		if err != nil || id <= 0 || strconv.FormatInt(id, 10) != s {
			return nil, fmt.Errorf("invalid %s entry %q", key, s)
		}
		out = append(out, id)
	}
	return out, nil
}

// resourceTokenLifetime returns the lifetime of a resource-bound access token.
// An out-of-range stored value is an error, not clamped: it can only get there
// by bypassing the console's validation, and guessing what was meant is worse
// than refusing to issue.
func (c *oidcClient) resourceTokenLifetime() (time.Duration, error) {
	s := c.cfg.ResourceAccessTokenLifetime
	if !resourceid.ValidTokenLifetime(s) {
		return 0, fmt.Errorf("resource_access_token_lifetime %d out of range", s)
	}
	if s == 0 {
		s = resourceTokenLifetimeDefault
	}
	return time.Duration(s) * time.Second, nil
}

func (c *oidcClient) RestrictAdditionalIdTokenScopes() func(scopes []string) []string {
	return func(scopes []string) []string { return scopes }
}

func (c *oidcClient) RestrictAdditionalAccessTokenScopes() func(scopes []string) []string {
	return func(scopes []string) []string { return scopes }
}

// IsScopeAllowed gates which scopes a client may request at the authorization
// endpoint (op.ValidateAuthReqScopes). Standard OIDC scopes are always
// permitted, and anything in the app's configured allowlist.
//
// A client with a resource allowlist may also request the scopes resource
// servers declare, but which ones depends on the `resource` of the request,
// which op does not pass here. So any well-formed scope passes this first
// filter, and CreateAuthRequest narrows the list (narrowScopes) once the
// resource is known. Every other caller uses allowsConfiguredScope.
func (c *oidcClient) IsScopeAllowed(scope string) bool {
	return c.allowsConfiguredScope(scope) || (c.resourcesEnabled() && validScopeToken(scope))
}

// allowsConfiguredScope: a standard OIDC scope or one in the app's allowlist.
func (c *oidcClient) allowsConfiguredScope(scope string) bool {
	switch scope {
	case oidc.ScopeOpenID, oidc.ScopeProfile, oidc.ScopeEmail, oidc.ScopePhone,
		oidc.ScopeAddress, oidc.ScopeOfflineAccess:
		return true
	}
	return slices.Contains(c.cfg.Scopes, scope)
}

// maxScopeTokenLen matches the longest name a resource server may declare.
const maxScopeTokenLen = 64

// validScopeToken: RFC 6749 §3.3 scope-token, %x21 / %x23-5B / %x5D-7E.
func validScopeToken(s string) bool {
	if s == "" || len(s) > maxScopeTokenLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x21 || c > 0x7E || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// narrowScopes keeps the scopes a client may hold for one request: the
// configured ones, plus those the granted resource declares now. A resource
// scope requested without its resource, or with another resource, or no
// longer declared, is dropped — the authorization server may issue fewer
// scopes than requested (RFC 6749 §3.3), and the token response says which.
func narrowScopes(c *oidcClient, scopes []string, res *grantedResource) []string {
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if c.allowsConfiguredScope(s) || (res != nil && slices.Contains(res.Scopes, s)) {
			out = append(out, s)
		}
	}
	return out
}

// PKCERequired reports whether this app refuses an authorization request that
// carries no code_challenge.
//
// zitadel only demands PKCE for public clients (auth method "none"). This is
// the per-app switch on top of that, so a confidential client can be held to
// the same bar — which is what OAuth 2.1 asks for. Not part of op.Client;
// Storage.CreateAuthRequest type-asserts for it.
//
// The `pkce_required` key was parsed into clientConfig for a long time and read
// by nothing, so an operator who set it got no enforcement and no warning.
//
// A client with a resource allowlist is always held to it, whatever the key
// says: its tokens open resource servers (MCP gateways), and both OAuth 2.1 and
// the MCP authorization spec require PKCE with S256 there. zitadel alone
// would let a confidential client skip PKCE and a public one use "plain".
func (c *oidcClient) PKCERequired() bool {
	return c.cfg.PKCERequired || c.resourcesEnabled()
}

// IDTokenUserinfoClaimsAssertion reports whether the identity claims should ride
// in the id_token as well as the userinfo endpoint. Default false: the spec
// prefers the smaller token, and a conformant RP fetches userinfo for the rest.
//
// Apps set `id_token_userinfo_claims: true` when their RP never calls userinfo —
// see the field's doc comment for why that is not a hypothetical.
func (c *oidcClient) IDTokenUserinfoClaimsAssertion() bool {
	return c.cfg.IDTokenUserinfoClaims
}

// --- ClientResolver ----------------------------------------------------------

// ClientStore resolves MXID apps as OIDC clients for the op.Storage.
type ClientStore struct {
	apps     resolver.AppResolver
	loginURL func(authRequestID string) string
	metadata *ClientMetadataResolver
}

var _ ClientResolver = (*ClientStore)(nil)

// NewClientStore wires a ClientStore. loginURL builds the BFF login redirect
// target carrying the authRequestID (the P6 bridge entrypoint).
func NewClientStore(apps resolver.AppResolver, loginURL func(authRequestID string) string) *ClientStore {
	return &ClientStore{apps: apps, loginURL: loginURL}
}

// WithClientMetadata enables clients registered by metadata document URL.
// Without it such an app resolves to invalid_client.
func (s *ClientStore) WithClientMetadata(m *ClientMetadataResolver) *ClientStore {
	s.metadata = m
	return s
}

func (s *ClientStore) resolve(ctx context.Context, clientID string) (*oidcClient, error) {
	app, err := s.apps.GetAppByClientID(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if app == nil {
		return nil, oidc.ErrInvalidClient().WithParent(fmt.Errorf("client not found"))
	}
	if app.Protocol != "oidc" {
		return nil, oidc.ErrInvalidClient().WithParent(fmt.Errorf("app %s is not an OIDC client", clientID))
	}
	if app.Status != 1 {
		return nil, oidc.ErrInvalidClient().WithParent(fmt.Errorf("client %s is disabled", clientID))
	}
	client := &oidcClient{app: app, cfg: parseClientConfig(app.ProtocolConfig), loginURL: s.loginURL}
	if isClientIDURL(app.ClientID) {
		md, err := s.clientMetadata(ctx, app.ClientID)
		if err != nil {
			return nil, err
		}
		client.md = md
	}
	return client, nil
}

// clientMetadata loads the document of a client registered by URL. Every
// failure is invalid_client: at the authorization endpoint op then answers
// with an error page and does not redirect, as the draft requires (§6.1).
func (s *ClientStore) clientMetadata(ctx context.Context, clientID string) (*clientMetadata, error) {
	if s.metadata == nil {
		return nil, oidc.ErrInvalidClient().WithParent(fmt.Errorf("client %s: metadata documents not enabled", clientID))
	}
	// A client_id equal to the issuer would let a token minted for that
	// client pass as one the issuer itself is the audience of (§10.1).
	if iss := op.IssuerFromContext(ctx); iss != "" && clientID == iss {
		return nil, oidc.ErrInvalidClient().WithParent(fmt.Errorf("client_id equals the issuer"))
	}
	md, err := s.metadata.Metadata(ctx, clientID)
	if err != nil {
		return nil, oidc.ErrInvalidClient().WithParent(err)
	}
	return md, nil
}

func (s *ClientStore) ClientByID(ctx context.Context, clientID string) (op.Client, error) {
	return s.resolve(ctx, clientID)
}

func (s *ClientStore) AuthorizeSecret(ctx context.Context, clientID, clientSecret string) error {
	app, err := s.apps.GetAppByClientID(ctx, clientID)
	if err != nil {
		return err
	}
	// A client registered by metadata document has no secret by definition
	// (the draft forbids shared secrets); refuse one even if the record holds
	// a hash.
	if app == nil || app.ClientSecret == "" || isClientIDURL(clientID) {
		return fmt.Errorf("invalid client credentials")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(app.ClientSecret), []byte(clientSecret)); err != nil {
		return fmt.Errorf("invalid client credentials")
	}
	return nil
}

// ClientKey returns a client's registered public JWK for private_key_jwt client
// authentication, matched by key id from the app's inline JWKS.
func (s *ClientStore) ClientKey(ctx context.Context, keyID, clientID string) (*jose.JSONWebKey, error) {
	app, err := s.apps.GetAppByClientID(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if app == nil {
		return nil, fmt.Errorf("client not found")
	}
	var set jose.JSONWebKeySet
	if isClientIDURL(app.ClientID) {
		// The keys come from the client's document, never the app record.
		md, err := s.clientMetadata(ctx, app.ClientID)
		if err != nil {
			return nil, err
		}
		if md.JWKS == nil {
			return nil, fmt.Errorf("client %s has no keys in its metadata document", clientID)
		}
		set = *md.JWKS
	} else {
		cfg := parseClientConfig(app.ProtocolConfig)
		if cfg.JWKS == "" {
			return nil, fmt.Errorf("client %s has no registered JWKS", clientID)
		}
		if err := json.Unmarshal([]byte(cfg.JWKS), &set); err != nil {
			return nil, fmt.Errorf("parse client JWKS: %w", err)
		}
	}
	for i := range set.Keys {
		if set.Keys[i].KeyID == keyID {
			return &set.Keys[i], nil
		}
	}
	// No kid match: if exactly one key, use it (clients often omit kid).
	if len(set.Keys) == 1 {
		return &set.Keys[0], nil
	}
	return nil, fmt.Errorf("no matching key for kid %q", keyID)
}
