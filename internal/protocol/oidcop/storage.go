package oidcop

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/redis/go-redis/v9"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/imkerbos/mxid/internal/domain/oidckey"
	"github.com/imkerbos/mxid/internal/protocol/resolver"
	"github.com/imkerbos/mxid/pkg/crypto"
	"github.com/imkerbos/mxid/pkg/event"
)

// ClientResolver resolves a client_id into an op.Client and validates client
// credentials. Implemented in client.go (P3) over MXID's app store.
type ClientResolver interface {
	ClientByID(ctx context.Context, clientID string) (op.Client, error)
	AuthorizeSecret(ctx context.Context, clientID, secret string) error
	// ClientKey returns a client's registered public JWK for private_key_jwt
	// client auth / JWT-profile grant. Returns an error when unknown.
	ClientKey(ctx context.Context, keyID, clientID string) (*jose.JSONWebKey, error)
}

// UserStatusResolver resolves whether a user account is currently active. Used
// by the refresh-token disabled-account guard: a disabled/offboarded user's
// refresh token must stop minting new access/id tokens immediately rather
// than lingering until the token's own expiry. Mirrors the check the
// hand-rolled engine performs at internal/protocol/oidc/handler.go:838.
type UserStatusResolver interface {
	IsUserActive(ctx context.Context, userID string) (bool, error)
}

// KeySource is the provider keyset: the active signing key and every key
// still published for verification. *oidckey.Service implements it.
type KeySource interface {
	LoadActiveSigningKey(ctx context.Context) (*rsa.PrivateKey, string, string, error)
	ListVerificationKeys(ctx context.Context) ([]oidckey.VerificationKey, error)
}

// ClaimsResolver fills id_token/userinfo claims from MXID identity, driven by
// scopes. Implemented in claims.go (P4).
type ClaimsResolver interface {
	SetUserinfo(ctx context.Context, info *oidc.UserInfo, userID, clientID string, scopes []string) error
	PrivateClaims(ctx context.Context, userID, clientID string, scopes []string) (map[string]any, error)
}

// Config carries token lifetimes.
type Config struct {
	AccessTokenLifetime  time.Duration
	RefreshTokenLifetime time.Duration
	AuthRequestLifetime  time.Duration
	CodeLifetime         time.Duration
}

// DefaultConfig returns sensible OIDC token lifetimes.
func DefaultConfig() Config {
	return Config{
		AccessTokenLifetime:  10 * time.Minute,
		RefreshTokenLifetime: 30 * 24 * time.Hour,
		AuthRequestLifetime:  15 * time.Minute,
		CodeLifetime:         5 * time.Minute,
	}
}

// Storage implements op.Storage backed by Redis (auth requests, codes, tokens),
// the provider keyset (oidckey), and MXID resolvers for clients + claims.
type Storage struct {
	rdb     *redis.Client
	keys    KeySource
	clients ClientResolver
	claims  ClaimsResolver
	// users resolves account active-status for the refresh-token
	// disabled-account guard (WS3-A). May be nil (e.g. minimal test setups),
	// in which case the guard is skipped.
	users UserStatusResolver
	// events publishes the reuse/theft-detection audit signal (WS3-B) onto
	// the shared domain event bus. A nil *event.Bus is safe — Publish
	// no-ops — so callers that don't wire audit aren't forced to stub it.
	events *event.Bus
	cfg    Config

	// RFC 8707 resource indicators (resource.go), wired by
	// WithResourceServers. All nil means every resource is refused.
	resources     ResourceServerResolver
	access        AccessChecker
	resourceUsers ResourceUserResolver

	// Resolving an id_token_hint to a user (endsession_user.go), wired by
	// WithSubjectUsers.
	subjectUsers   SubjectUsers
	subjectTenants resolver.TenantResolver
	sharedTenantID int64
}

// NewStorage wires a Storage.
func NewStorage(rdb *redis.Client, keys KeySource, clients ClientResolver, claims ClaimsResolver, users UserStatusResolver, events *event.Bus, cfg Config) *Storage {
	return &Storage{rdb: rdb, keys: keys, clients: clients, claims: claims, users: users, events: events, cfg: cfg}
}

// Compile-time assertion that we satisfy the full op.Storage contract.
var _ op.Storage = (*Storage)(nil)

// Compile-time assertion that Storage implements the optional
// op.CanSetUserinfoFromRequest hook (claims.go's SetUserinfoFromRequest),
// which is how id_token `sid` (and any future request-scoped claim) reaches
// the id_token — see CreateIDToken in zitadel/oidc's pkg/op/token.go.
var _ op.CanSetUserinfoFromRequest = (*Storage)(nil)

// --- Redis key helpers -------------------------------------------------------

func kAuthReq(id string) string   { return "oidc:authreq:" + id }
func kCode(code string) string    { return "oidc:code:" + code }
func kToken(id string) string     { return "oidc:token:" + id }
func kRefresh(tok string) string  { return "oidc:refresh:" + tok }
func kUserTok(u, c string) string { return "oidc:utk:" + u + ":" + c }

// kClientUsers indexes which users currently hold tokens for a client, so an
// operator can revoke a whole client's tokens without a Redis SCAN. The
// per-(user, client) sets alone cannot be enumerated by client — recovering the
// user half would mean scanning a keyspace shared with sessions and tickets,
// on a live instance, at the moment containment is most urgent.
func kClientUsers(c string) string { return "oidc:clientusers:" + c }

// kRefreshConsumed marks a refresh token as spent (see renewRefreshToken):
// its presence for a token no longer live is the reuse/theft signal.
func kRefreshConsumed(tok string) string { return "oidc:refreshconsumed:" + tok }

// kRefreshFamily indexes every live refresh token descended from the same
// initial issuance, so reuse detection can revoke the whole chain at once.
func kRefreshFamily(familyID string) string { return "oidc:refreshfamily:" + familyID }

func (s *Storage) setJSON(ctx context.Context, key string, v any, ttl time.Duration) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.rdb.Set(ctx, key, b, ttl).Err()
}

func (s *Storage) getJSON(ctx context.Context, key string, v any) (bool, error) {
	b, err := s.rdb.Get(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal(b, v)
}

// --- AuthStorage: auth requests + codes -------------------------------------

// pkceRequirer is the optional capability an op.Client can expose to demand
// PKCE for itself. Kept as a local interface so Storage does not need to know
// the concrete client type.
type pkceRequirer interface {
	PKCERequired() bool
}

// enforcePKCE rejects an authorization request that omits code_challenge for an
// app configured with pkce_required, and rejects the downgrade to the "plain"
// challenge method. zitadel enforces PKCE only for public clients; this extends
// it per app, so a confidential client can be held to the OAuth 2.1 bar.
//
// Fails open when no client resolver is wired (tests) or the client cannot be
// resolved — the request is rejected further along by the library's own client
// validation, and this hook must not become a second, divergent gate.
func (s *Storage) enforcePKCE(ctx context.Context, req *oidc.AuthRequest) error {
	if s.clients == nil {
		return nil
	}
	client, err := s.clients.ClientByID(ctx, req.ClientID)
	if err != nil || client == nil {
		return nil
	}
	requirer, ok := client.(pkceRequirer)
	if !ok || !requirer.PKCERequired() {
		return nil
	}
	if req.CodeChallenge == "" {
		return oidc.ErrInvalidRequest().WithDescription("code_challenge is required for this client")
	}
	if req.CodeChallengeMethod != oidc.CodeChallengeMethodS256 {
		return oidc.ErrInvalidRequest().WithDescription("code_challenge_method must be S256")
	}
	return nil
}

func (s *Storage) CreateAuthRequest(ctx context.Context, req *oidc.AuthRequest, userID string) (op.AuthRequest, error) {
	if len(req.Prompt) == 1 && req.Prompt[0] == oidc.PromptNone {
		// No login UI can run under prompt=none → fail per spec.
		return nil, oidc.ErrLoginRequired()
	}
	if err := s.enforcePKCE(ctx, req); err != nil {
		return nil, err
	}
	granted, err := s.resourceForAuthorize(ctx, req.ClientID)
	if err != nil {
		return nil, err
	}
	id, err := crypto.GenerateBase62(24)
	if err != nil {
		return nil, err
	}
	ar := authRequestFromOIDC(req, id, userID)
	// Resource scopes passed op's first filter on form alone (IsScopeAllowed);
	// keep only those the granted resource declares.
	if client := s.resourceClient(ctx, req.ClientID); client != nil && client.resourcesEnabled() {
		ar.Scopes = narrowScopes(client, ar.Scopes, granted)
	}
	// Persist the idp_initiated flag captured off the raw request by the
	// withIdpInitiated wrapper (provider.go). The login bridge reads it to keep
	// portal-launched logins seamless (no SSO login-confirmation).
	ar.IdpInitiated = idpInitiatedFromContext(ctx)
	if granted != nil {
		ar.Audience = []string{granted.Identifier}
		ar.Resource = granted.Identifier
		ar.ResourceID = granted.ID
		ar.ResourceName = granted.Name
		// idp_initiated skips the SSO confirmation, and any caller can add it
		// to an authorize URL. For a token that opens a resource server, the
		// user must always see — and approve — what is being requested.
		ar.IdpInitiated = false
	}
	if err := s.setJSON(ctx, kAuthReq(id), ar, s.cfg.AuthRequestLifetime); err != nil {
		return nil, err
	}
	return ar, nil
}

func (s *Storage) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	var ar authRequest
	ok, err := s.getJSON(ctx, kAuthReq(id), &ar)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("auth request not found")
	}
	return &ar, nil
}

func (s *Storage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	id, err := s.rdb.Get(ctx, kCode(code)).Result()
	if errors.Is(err, redis.Nil) {
		return nil, fmt.Errorf("code invalid or expired")
	}
	if err != nil {
		return nil, err
	}
	return s.AuthRequestByID(ctx, id)
}

func (s *Storage) SaveAuthCode(ctx context.Context, id string, code string) error {
	return s.rdb.Set(ctx, kCode(code), id, s.cfg.CodeLifetime).Err()
}

func (s *Storage) DeleteAuthRequest(ctx context.Context, id string) error {
	return s.rdb.Del(ctx, kAuthReq(id)).Err()
}

// AuthRequestDone marks an auth request authenticated. Called by the login
// bridge (P6) after the user authenticates + consents through the portal.
// sessionID is the shared protocol-namespace session id (empty if the caller
// has none, e.g. tests) — see authRequest.SessionID.
func (s *Storage) AuthRequestDone(ctx context.Context, id, userID string, authTime time.Time, amr []string, sessionID string) error {
	var ar authRequest
	ok, err := s.getJSON(ctx, kAuthReq(id), &ar)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("auth request not found")
	}
	ar.UserID = userID
	ar.IsDone = true
	ar.AuthAt = authTime
	if len(amr) > 0 {
		ar.AMR = amr
	}
	if sessionID != "" {
		ar.SessionID = sessionID
	}
	return s.setJSON(ctx, kAuthReq(id), &ar, s.cfg.AuthRequestLifetime)
}

// --- AuthStorage: tokens -----------------------------------------------------

func (s *Storage) CreateAccessToken(ctx context.Context, request op.TokenRequest) (string, time.Time, error) {
	if xr, ok := request.(op.TokenExchangeRequest); ok {
		return s.createExchangedToken(ctx, xr)
	}
	clientID, _, _, _ := getInfoFromRequest(request)
	res, lifetime, err := s.resourceForToken(ctx, request)
	if err != nil {
		return "", time.Time{}, err
	}
	tok, err := s.storeAccessToken(ctx, clientID, "", request.GetSubject(), request.GetAudience(), request.GetScopes(), res, lifetime)
	if err != nil {
		return "", time.Time{}, err
	}
	s.publishTokenEvent(ctx, event.OIDCTokenIssued, tok)
	return tok.ID, tok.Expiration, nil
}

func (s *Storage) CreateAccessAndRefreshTokens(ctx context.Context, request op.TokenRequest, currentRefreshToken string) (string, string, time.Time, error) {
	// Token exchange issues access tokens only (ValidateTokenExchangeRequest
	// pins requested_token_type); reaching here would mint a refresh token.
	if _, ok := request.(op.TokenExchangeRequest); ok {
		return "", "", time.Time{}, oidc.ErrInvalidRequest().WithDescription("token exchange issues access tokens only")
	}
	clientID, authTime, amr, sessionID := getInfoFromRequest(request)
	res, lifetime, err := s.resourceForToken(ctx, request)
	if err != nil {
		return "", "", time.Time{}, err
	}

	// Code flow: no current refresh token → mint a fresh access + refresh pair.
	if currentRefreshToken == "" {
		refreshID, err := crypto.GenerateBase62(32)
		if err != nil {
			return "", "", time.Time{}, err
		}
		access, err := s.storeAccessToken(ctx, clientID, refreshID, request.GetSubject(), request.GetAudience(), request.GetScopes(), res, lifetime)
		if err != nil {
			return "", "", time.Time{}, err
		}
		refresh, err := s.storeRefreshToken(ctx, refreshID, access, amr, authTime, sessionID)
		if err != nil {
			return "", "", time.Time{}, err
		}
		s.publishTokenEvent(ctx, event.OIDCTokenIssued, access)
		return access.ID, refresh.Token, access.Expiration, nil
	}

	// Refresh flow: rotate. Mint new refresh string + access, swap atomically.
	newRefresh, err := crypto.GenerateBase62(32)
	if err != nil {
		return "", "", time.Time{}, err
	}
	access, err := s.storeAccessToken(ctx, clientID, newRefresh, request.GetSubject(), request.GetAudience(), request.GetScopes(), res, lifetime)
	if err != nil {
		return "", "", time.Time{}, err
	}
	if err := s.renewRefreshToken(ctx, currentRefreshToken, newRefresh, access); err != nil {
		return "", "", time.Time{}, err
	}
	s.publishTokenEvent(ctx, event.OIDCTokenRefreshed, access)
	return access.ID, newRefresh, access.Expiration, nil
}

// TokenRequestByRefreshToken is op's first (non-mutating) gate on every
// refresh_token grant: it loads the presented token before op decides whether
// to proceed to rotation (CreateAccessAndRefreshTokens/renewRefreshToken). An
// error here aborts the whole exchange — rotation never runs — which makes
// this the right place for the two refresh-token security checks that must
// deny the grant outright rather than merely fail to rotate:
//
//   - WS3-A disabled-account guard: the token is live, but its owner is no
//     longer active. Deny and revoke the family so the token cannot be
//     retried once denied here.
//   - WS3-B reuse detection: the token is NOT live, but a consumed-marker
//     shows it was already rotated away — someone just replayed a spent
//     token (theft signal). Revoke the whole family (including the live
//     descendant) and raise an audit event.
//
// The happy path (live token, active user) does not mutate anything —
// consumption happens later, only once rotation actually succeeds, in
// renewRefreshToken.
func (s *Storage) TokenRequestByRefreshToken(ctx context.Context, token string) (op.RefreshTokenRequest, error) {
	var rt refreshToken
	ok, err := s.getJSON(ctx, kRefresh(token), &rt)
	if err != nil {
		return nil, err
	}
	if !ok {
		s.checkReuse(ctx, token)
		return nil, op.ErrInvalidRefreshToken
	}
	if s.users != nil {
		active, err := s.users.IsUserActive(ctx, rt.UserID)
		if err != nil || !active {
			s.revokeFamily(ctx, rt.FamilyID)
			return nil, op.ErrInvalidRefreshToken
		}
	}
	return &refreshTokenRequest{refreshToken: &rt}, nil
}

func (s *Storage) GetRefreshTokenInfo(ctx context.Context, clientID string, token string) (string, string, error) {
	var rt refreshToken
	ok, err := s.getJSON(ctx, kRefresh(token), &rt)
	if err != nil {
		return "", "", err
	}
	if !ok {
		return "", "", op.ErrInvalidRefreshToken
	}
	return rt.UserID, rt.ID, nil
}

// TerminateSession revokes every token the client holds for the user. userID is
// the internal id; an end-session request goes through
// TerminateSessionFromRequest, which finds it.
func (s *Storage) TerminateSession(ctx context.Context, userID string, clientID string) error {
	idx := kUserTok(userID, clientID)
	members, err := s.rdb.SMembers(ctx, idx).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return err
	}
	if len(members) > 0 {
		// On failure the index stays, so that a retry still finds the tokens.
		if err := s.rdb.Del(ctx, members...).Err(); err != nil {
			return err
		}
	}
	return s.rdb.Del(ctx, idx).Err()
}

func (s *Storage) RevokeToken(ctx context.Context, tokenIDOrToken string, userID string, clientID string) *oidc.Error {
	// Access token (looked up by ID).
	var at accessToken
	ok, err := s.getJSON(ctx, kToken(tokenIDOrToken), &at)
	if err != nil {
		return oidc.ErrServerError().WithDescription("%s", err.Error())
	}
	if ok {
		if at.ClientID != clientID {
			return oidc.ErrInvalidClient().WithDescription("token was not issued for this client")
		}
		_ = s.rdb.Del(ctx, kToken(at.ID)).Err()
		return nil
	}
	// Refresh token (looked up by the token string).
	var rt refreshToken
	ok, err = s.getJSON(ctx, kRefresh(tokenIDOrToken), &rt)
	if err != nil {
		return oidc.ErrServerError().WithDescription("%s", err.Error())
	}
	if !ok {
		// Neither access nor refresh — already invalid; revocation is a no-op.
		return nil
	}
	if rt.ClientID != clientID {
		return oidc.ErrInvalidClient().WithDescription("token was not issued for this client")
	}
	_ = s.rdb.Del(ctx, kRefresh(rt.Token), kToken(rt.AccessTokenID)).Err()
	return nil
}

// --- AuthStorage: keys -------------------------------------------------------

func (s *Storage) SigningKey(ctx context.Context) (op.SigningKey, error) {
	priv, kid, alg, err := s.keys.LoadActiveSigningKey(ctx)
	if err != nil {
		return nil, err
	}
	return signingKey{id: kid, alg: joseAlg(alg), key: priv}, nil
}

func (s *Storage) SignatureAlgorithms(ctx context.Context) ([]jose.SignatureAlgorithm, error) {
	_, _, alg, err := s.keys.LoadActiveSigningKey(ctx)
	if err != nil {
		return nil, err
	}
	return []jose.SignatureAlgorithm{joseAlg(alg)}, nil
}

func (s *Storage) KeySet(ctx context.Context) ([]op.Key, error) {
	vks, err := s.keys.ListVerificationKeys(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]op.Key, 0, len(vks))
	for _, vk := range vks {
		out = append(out, publicKey{id: vk.KID, alg: joseAlg(vk.Algorithm), key: vk.Public})
	}
	return out, nil
}

// --- OPStorage: clients ------------------------------------------------------

func (s *Storage) GetClientByClientID(ctx context.Context, clientID string) (op.Client, error) {
	return s.clients.ClientByID(ctx, clientID)
}

func (s *Storage) AuthorizeClientIDSecret(ctx context.Context, clientID, clientSecret string) error {
	return s.clients.AuthorizeSecret(ctx, clientID, clientSecret)
}

func (s *Storage) GetKeyByIDAndClientID(ctx context.Context, keyID, clientID string) (*jose.JSONWebKey, error) {
	return s.clients.ClientKey(ctx, keyID, clientID)
}

func (s *Storage) ValidateJWTProfileScopes(ctx context.Context, userID string, scopes []string) ([]string, error) {
	// Permissive: JWT-profile (service-account) grants keep their requested
	// scopes. Tighten here if per-subject scope restriction is needed.
	return scopes, nil
}

// --- OPStorage: claims -------------------------------------------------------

// SetUserinfoFromScopes is deprecated in op; claims come from SetUserinfoFromRequest /
// GetPrivateClaimsFromScopes. Kept as a no-op per the interface contract.
func (s *Storage) SetUserinfoFromScopes(ctx context.Context, userinfo *oidc.UserInfo, userID, clientID string, scopes []string) error {
	return nil
}

func (s *Storage) SetUserinfoFromToken(ctx context.Context, userinfo *oidc.UserInfo, tokenID, subject, origin string) error {
	var at accessToken
	ok, err := s.getJSON(ctx, kToken(tokenID), &at)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("token is invalid or has expired")
	}
	if at.Expiration.Before(time.Now()) {
		return fmt.Errorf("token is expired")
	}
	return s.claims.SetUserinfo(ctx, userinfo, at.Subject, at.ClientID, at.Scopes)
}

func (s *Storage) SetIntrospectionFromToken(ctx context.Context, introspection *oidc.IntrospectionResponse, tokenID, subject, clientID string) error {
	var at accessToken
	ok, err := s.getJSON(ctx, kToken(tokenID), &at)
	if err != nil {
		return err
	}
	if !ok || at.Expiration.Before(time.Now()) {
		return fmt.Errorf("token is invalid or has expired")
	}
	// Token must have been issued for the introspecting client (as audience).
	if !slices.Contains(at.Audience, clientID) {
		return fmt.Errorf("token was not issued for this client")
	}
	userinfo := new(oidc.UserInfo)
	if err := s.claims.SetUserinfo(ctx, userinfo, at.Subject, at.ClientID, at.Scopes); err != nil {
		return err
	}
	introspection.SetUserInfo(userinfo)
	introspection.Scope = at.Scopes
	introspection.ClientID = at.ClientID
	introspection.TokenType = oidc.BearerToken
	introspection.Expiration = oidc.FromTime(at.Expiration)
	introspection.Audience = at.Audience
	return nil
}

func (s *Storage) GetPrivateClaimsFromScopes(ctx context.Context, userID, clientID string, scopes []string) (map[string]any, error) {
	return s.claims.PrivateClaims(ctx, userID, clientID, scopes)
}

// --- Health ------------------------------------------------------------------

func (s *Storage) Health(ctx context.Context) error {
	return s.rdb.Ping(ctx).Err()
}

// --- token helpers -----------------------------------------------------------

// storeAccessToken persists an access token. res is the resource it is bound
// to (nil for none); lifetime is the token's validity, which the caller takes
// from resourceForToken so the resource and its lifetime are decided together.
func (s *Storage) storeAccessToken(ctx context.Context, clientID, refreshID, subject string, audience, scopes []string, res *grantedResource, lifetime time.Duration, extra ...func(*accessToken)) (*accessToken, error) {
	id, err := crypto.GenerateBase62(32)
	if err != nil {
		return nil, err
	}
	if lifetime <= 0 {
		lifetime = s.cfg.AccessTokenLifetime
	}
	at := &accessToken{
		ID:             id,
		ClientID:       clientID,
		Subject:        subject,
		RefreshTokenID: refreshID,
		Audience:       audience,
		Scopes:         scopes,
		Expiration:     time.Now().Add(lifetime),
	}
	if res != nil {
		// Belt and braces: whatever the request object carried, a
		// resource-bound token's audience is exactly the resource.
		at.Audience = []string{res.Identifier}
		at.Resource = res.Identifier
		at.ResourceID = res.ID
	}
	for _, f := range extra {
		f(at)
	}
	if err := s.setJSON(ctx, kToken(id), at, lifetime); err != nil {
		return nil, err
	}
	s.indexAdd(ctx, subject, clientID, kToken(id))
	return at, nil
}

func (s *Storage) storeRefreshToken(ctx context.Context, refreshID string, access *accessToken, amr []string, authTime time.Time, sessionID string) (*refreshToken, error) {
	familyID, err := crypto.GenerateBase62(24)
	if err != nil {
		return nil, err
	}
	rt := &refreshToken{
		ID:            refreshID,
		Token:         refreshID,
		FamilyID:      familyID,
		AuthTime:      authTime,
		AMR:           amr,
		Audience:      access.Audience,
		Resource:      access.Resource,
		ResourceID:    access.ResourceID,
		UserID:        access.Subject,
		ClientID:      access.ClientID,
		Scopes:        access.Scopes,
		AccessTokenID: access.ID,
		SessionID:     sessionID,
		Expiration:    time.Now().Add(s.cfg.RefreshTokenLifetime),
	}
	if err := s.setJSON(ctx, kRefresh(rt.Token), rt, s.cfg.RefreshTokenLifetime); err != nil {
		return nil, err
	}
	s.indexAdd(ctx, rt.UserID, rt.ClientID, kRefresh(rt.Token))
	s.familyAdd(ctx, familyID, rt.Token)
	return rt, nil
}

// renewRefreshToken implements refresh token rotation (RFC 6819 §5.2.2.3):
// delete the presented token + its access token, then write a new record in
// the same family. The presented token is also marked "consumed" (kept as a
// tombstone until its original expiry) so that if it ever resurfaces —
// someone replayed a stolen refresh token — TokenRequestByRefreshToken's
// checkReuse recognizes it and cascades the family revoke.
func (s *Storage) renewRefreshToken(ctx context.Context, currentToken, newToken string, access *accessToken) error {
	var rt refreshToken
	ok, err := s.getJSON(ctx, kRefresh(currentToken), &rt)
	if err != nil {
		return err
	}
	if !ok {
		// Not live — if it was already consumed by a prior rotation, this is
		// a replay: cascade the family revoke here too (defense in depth
		// alongside the same check in TokenRequestByRefreshToken, in case a
		// caller ever reaches renewRefreshToken without going through it).
		s.checkReuse(ctx, currentToken)
		return oidc.ErrInvalidGrant().WithDescription("invalid refresh token")
	}
	if rt.Expiration.Before(time.Now()) {
		return oidc.ErrInvalidGrant().WithDescription("expired refresh token")
	}
	_ = s.rdb.Del(ctx, kRefresh(currentToken), kToken(rt.AccessTokenID)).Err()

	remaining := time.Until(rt.Expiration)
	if remaining < time.Minute {
		remaining = time.Minute
	}
	marker := consumedMarker{FamilyID: rt.FamilyID, UserID: rt.UserID, ClientID: rt.ClientID}
	_ = s.setJSON(ctx, kRefreshConsumed(currentToken), &marker, remaining)

	rt.ID = newToken
	rt.Token = newToken
	rt.AccessTokenID = access.ID
	rt.Expiration = time.Now().Add(s.cfg.RefreshTokenLifetime)
	if err := s.setJSON(ctx, kRefresh(newToken), &rt, s.cfg.RefreshTokenLifetime); err != nil {
		return err
	}
	s.indexAdd(ctx, rt.UserID, rt.ClientID, kRefresh(newToken))

	if rt.FamilyID != "" {
		familyKey := kRefreshFamily(rt.FamilyID)
		pipe := s.rdb.Pipeline()
		pipe.SRem(ctx, familyKey, currentToken)
		pipe.SAdd(ctx, familyKey, newToken)
		pipe.Expire(ctx, familyKey, s.cfg.RefreshTokenLifetime)
		_, _ = pipe.Exec(ctx)
	}
	return nil
}

// familyAdd registers a refresh token under its family index, used by
// revokeFamily to find every live member to cascade-delete on reuse
// detection or a disabled-account denial.
func (s *Storage) familyAdd(ctx context.Context, familyID, token string) {
	if familyID == "" {
		return
	}
	familyKey := kRefreshFamily(familyID)
	pipe := s.rdb.Pipeline()
	pipe.SAdd(ctx, familyKey, token)
	pipe.Expire(ctx, familyKey, s.cfg.RefreshTokenLifetime)
	_, _ = pipe.Exec(ctx)
}

// revokeFamily deletes every live refresh token (and its paired access
// token) belonging to familyID, plus the family index itself. Called when
// reuse detection trips (a spent token was replayed) or when the owning
// account is no longer active: either way the whole rotation chain must die
// immediately, including whichever token in it is currently "live" — not
// just the one that was presented.
func (s *Storage) revokeFamily(ctx context.Context, familyID string) {
	if familyID == "" {
		return
	}
	familyKey := kRefreshFamily(familyID)
	members, err := s.rdb.SMembers(ctx, familyKey).Result()
	if err != nil {
		return
	}
	for _, tok := range members {
		var rt refreshToken
		if ok, _ := s.getJSON(ctx, kRefresh(tok), &rt); ok && rt.AccessTokenID != "" {
			_ = s.rdb.Del(ctx, kToken(rt.AccessTokenID)).Err()
		}
		_ = s.rdb.Del(ctx, kRefresh(tok)).Err()
	}
	_ = s.rdb.Del(ctx, familyKey).Err()
}

// checkReuse inspects the consumed-marker for a refresh token that was just
// found NOT live. A marker present means the token was already rotated away
// and is now being replayed — the reuse/theft signal (RFC 6819 §5.2.2.3):
// revoke the entire family (including the live descendant token) and raise
// an audit event so operators can see the incident. A token with no marker
// either never existed or already expired naturally — neither is reuse, so
// nothing is revoked (there is nothing left to revoke). Returns whether
// reuse was detected.
func (s *Storage) checkReuse(ctx context.Context, token string) bool {
	var marker consumedMarker
	ok, err := s.getJSON(ctx, kRefreshConsumed(token), &marker)
	if err != nil || !ok || marker.FamilyID == "" {
		return false
	}
	s.revokeFamily(ctx, marker.FamilyID)
	if s.events != nil {
		s.events.Publish(ctx, event.Event{Type: event.OIDCTokenReuse, Payload: map[string]any{
			"user_id":   marker.UserID,
			"client_id": marker.ClientID,
		}})
	}
	return true
}

// scanClientUsers finds the users holding tokens for a client by walking the
// forward index keys, oidc:utk:<user>:<client>.
//
// SCAN, not KEYS: this runs against the shared production keyspace (sessions,
// tickets, auth requests all live there), and KEYS blocks the server for the
// length of that walk. SCAN is cursor-based and yields. It is still O(keyspace),
// which is why it is confined to this operator-triggered action and never the
// request path, and why the cursor loop is bounded — a revoke that never
// returns is its own kind of failure during an incident.
//
// The MATCH pattern cannot be trusted on its own. "oidc:utk:*:demo" also
// matches "oidc:utk:7:other:demo", and a client id is attacker-influenced only
// in the sense that an operator typed it — but a wrong parse here revokes
// SOMEONE ELSE'S tokens. So every key is re-checked against the exact
// ":"+clientID suffix before its user half is taken.
func (s *Storage) scanClientUsers(ctx context.Context, clientID string) ([]string, error) {
	const (
		scanBatch  = 500
		maxCursors = 10000
		keyPrefix  = "oidc:utk:"
	)
	suffix := ":" + clientID
	var (
		out    []string
		cursor uint64
	)
	for i := 0; i < maxCursors; i++ {
		keys, next, err := s.rdb.Scan(ctx, cursor, keyPrefix+"*"+suffix, scanBatch).Result()
		if err != nil {
			return out, err
		}
		for _, k := range keys {
			if !strings.HasPrefix(k, keyPrefix) || !strings.HasSuffix(k, suffix) {
				continue
			}
			user := k[len(keyPrefix) : len(k)-len(suffix)]
			// A user id never contains ":"; anything that does is a key whose
			// client half merely ends with this client id.
			if user == "" || strings.Contains(user, ":") {
				continue
			}
			out = append(out, user)
		}
		cursor = next
		if cursor == 0 {
			return out, nil
		}
	}
	return out, fmt.Errorf("scan for client %s did not finish within %d cursors", clientID, maxCursors)
}

// indexAdd tracks a token key under (user, client) so TerminateSession can
// revoke all of a user's tokens for a client on logout.
func (s *Storage) indexAdd(ctx context.Context, userID, clientID, tokenKey string) {
	if userID == "" || clientID == "" {
		return
	}
	idx := kUserTok(userID, clientID)
	_ = s.rdb.SAdd(ctx, idx, tokenKey).Err()
	_ = s.rdb.Expire(ctx, idx, s.cfg.RefreshTokenLifetime).Err()

	// Reverse index for RevokeAllForClient. Same TTL as the forward index, so
	// it self-cleans with the longest-lived token it can describe and never
	// grows into a permanent record of who ever used an app.
	cidx := kClientUsers(clientID)
	_ = s.rdb.SAdd(ctx, cidx, userID).Err()
	_ = s.rdb.Expire(ctx, cidx, s.cfg.RefreshTokenLifetime).Err()
}

// RevokeAllForClient deletes every access and refresh token this IdP currently
// holds for one client, across all users. Returns how many users were affected.
//
// This is the operator action for a leaked client secret, which nothing else
// covered. RevokeToken is the RFC 7009 endpoint and needs the token string,
// which an operator does not have; TerminateSession covers one user at a time;
// consent revocation revokes consent, not tokens. The only lever left was
// disabling the whole application, which also stops every legitimate login —
// correct when the application itself is compromised, far too blunt when only
// its tokens are.
//
// Already-issued ACCESS tokens are not all reachable this way: they are
// self-contained JWTs that relying parties verify by signature, so one that is
// cached at an RP stays valid until it expires (one hour by default). Nothing
// at the IdP can shorten that. What this does guarantee is that no NEW token
// can be minted from a refresh token we previously issued.
//
// Errors from individual users are collected rather than returned early: a
// partial revoke must not stop at the first bad key, and the
// caller needs to know it was partial.
//
// The user set is the UNION of the reverse index and a scan of the forward
// per-(user, client) keys. The index alone is not enough: indexAdd writes it
// only when a token is ISSUED, so every token minted before this index existed
// is invisible to it. A revoke driven by the index alone would then report zero
// users and succeed, while those tokens stayed live — and "no live tokens" and
// "no record of them" would be indistinguishable to the operator reading that
// zero, during exactly the incident the action exists for. With the scan, a
// zero means zero.
func (s *Storage) RevokeAllForClient(ctx context.Context, clientID string) (int, error) {
	if clientID == "" {
		return 0, nil
	}
	cidx := kClientUsers(clientID)
	indexed, err := s.rdb.SMembers(ctx, cidx).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return 0, err
	}
	seen := make(map[string]struct{}, len(indexed))
	users := make([]string, 0, len(indexed))
	for _, u := range indexed {
		if _, dup := seen[u]; !dup {
			seen[u] = struct{}{}
			users = append(users, u)
		}
	}
	scanned, scanErr := s.scanClientUsers(ctx, clientID)
	for _, u := range scanned {
		if _, dup := seen[u]; !dup {
			seen[u] = struct{}{}
			users = append(users, u)
		}
	}

	var firstErr error
	if scanErr != nil {
		// Report it, but still revoke what the index knows: a partial
		// containment beats refusing to act.
		firstErr = scanErr
	}
	revoked := 0
	for _, u := range users {
		if err := s.TerminateSession(ctx, u, clientID); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		revoked++
	}
	// Drop the index last: a failed revoke above must stay discoverable on a
	// retry rather than being forgotten because the index was cleared.
	if firstErr == nil {
		_ = s.rdb.Del(ctx, cidx).Err()
	}
	return revoked, firstErr
}

// getInfoFromRequest extracts client_id, auth_time, amr and the shared
// protocol session id from the various op.TokenRequest concrete types we hand
// back from the storage. sessionID is carried onto the refresh token so
// id_tokens reissued via the refresh_token grant keep the same `sid`.
func getInfoFromRequest(req op.TokenRequest) (clientID string, authTime time.Time, amr []string, sessionID string) {
	switch r := req.(type) {
	case *authRequest:
		return r.ClientID, r.AuthAt, r.AMR, r.SessionID
	case *refreshTokenRequest:
		return r.ClientID, r.AuthTime, r.AMR, r.SessionID
	case *clientCredentialsRequest:
		// No user, no AMR/session — client_credentials has no login.
		return r.clientID, time.Time{}, nil, ""
	}
	return "", time.Time{}, nil, ""
}

// publishTokenEvent audits a token issuance or refresh. These events were
// subscribed to by the audit service from the start but never published, so
// no issuance was on record at all.
//
// It fires when the token is stored, before zitadel signs a JWT access token
// and before the id_token is built — storage sees nothing later. If either
// step then fails, the record says "issued" for a token the client never
// received (it expires unused in Redis). Accepted: an extra entry is safer
// than a missing one, and moving this behind the response needs a new seam.
func (s *Storage) publishTokenEvent(ctx context.Context, eventType string, at *accessToken) {
	if s.events == nil || at == nil {
		return
	}
	payload := map[string]any{
		"client_id": at.ClientID,
		"scope":     strings.Join(at.Scopes, " "),
	}
	if at.Subject != "" && at.Subject != at.ClientID {
		payload["user_id"] = at.Subject
	}
	if at.Resource != "" {
		payload["resource"] = at.Resource
	}
	if client := s.resourceClient(ctx, at.ClientID); client != nil {
		payload["app_id"] = client.app.ID
		if client.app.TenantID != 0 {
			payload["tenant_id"] = client.app.TenantID
		}
	}
	s.events.Publish(ctx, event.Event{Type: eventType, Payload: payload})
}
