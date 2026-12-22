// Package oidc is the generic OpenID Connect upstream connector: any OP that
// publishes discovery can be an external IdP. It ships in every edition and
// needs no license.
//
// Flow: Authorization Code with PKCE S256 and a per-login nonce, both kept in
// the framework's server-side state entry. The ID token is verified with the
// zitadel/oidc verifier against the discovered JWKS and a fixed asymmetric
// algorithm allow-list.
package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/client/rp"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"

	"github.com/imkerbos/mxid/pkg/externalidp"
)

func init() {
	externalidp.DefaultRegistry.Register(externalidp.TypeOIDC, newProvider)
}

// allowedAlgs is the server-side ID-token algorithm allow-list. Asymmetric
// only: an HS* token would be verifiable with the client secret, which the
// OP is not the only holder of. Never taken from the token or discovery.
var allowedAlgs = []string{"RS256", "ES256"}

const (
	defaultUsernameClaim = "preferred_username"
	maxScopes            = 16
	maxIssuerLen         = 512
	maxClientIDLen       = 256
	// Bounds on ExternalIdentity.Raw, which is persisted per identity.
	maxRawKeys       = 64
	maxRawValueBytes = 1024

	stateNonce = "nonce"
	statePKCE  = "pkce_verifier"

	// clockSkew tolerates an OP clock running ahead (iat in the future). The
	// library applies the same offset to exp, so a token must also have more
	// than this left to live.
	clockSkew = 60 * time.Second

	// ExternalID is "<issuerTag>:<sub>". The tag binds a binding to the OP it
	// was made with: re-pointing a row at another issuer, or recreating a
	// code, must not let that OP's user with the same sub into the old account.
	issuerTagLen = 32 // hex chars of sha256(issuer), 128 bits
	// maxExternalIDLen is mxid_user_identity.external_id (VARCHAR(256)).
	maxExternalIDLen = 256
	maxSubLen        = maxExternalIDLen - issuerTagLen - 1
)

var (
	scopeTokenRe = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]{1,64}$`)
	claimNameRe  = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	oauthCodeRe  = regexp.MustCompile(`^[a-z_]{1,40}$`)
)

// Config is the JSON stored in the IdP row's config for type "oidc".
// Unknown keys are ignored, as for the other connectors.
type Config struct {
	Issuer       string   `json:"issuer"`
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	Scopes       []string `json:"scopes,omitempty"`
	// UsernameClaim names the claim used as the local username.
	UsernameClaim string `json:"username_claim,omitempty"`
	// TrustUnverifiedEmail accepts an email the OP does not mark verified.
	TrustUnverifiedEmail bool `json:"trust_unverified_email,omitempty"`
}

type provider struct {
	idp      *externalidp.ExternalIDP
	cfg      Config
	hc       *http.Client
	cache    *discoveryCache
	cacheKey string
}

// newProvider is the registered factory. It always uses the SSRF-guarded
// production client; tests reach build directly with their own.
func newProvider(idp *externalidp.ExternalIDP) (externalidp.Provider, error) {
	hc, err := productionClient()
	if err != nil {
		return nil, err
	}
	return build(idp, hc, defaultCache)
}

func build(idp *externalidp.ExternalIDP, hc *http.Client, cache *discoveryCache) (*provider, error) {
	var cfg Config
	if err := json.Unmarshal(idp.Config, &cfg); err != nil {
		return nil, fmt.Errorf("%w: config is not valid JSON for oidc", externalidp.ErrInvalidConfig)
	}
	if err := validateIssuer(cfg.Issuer); err != nil {
		return nil, err
	}
	if cfg.ClientID == "" || len(cfg.ClientID) > maxClientIDLen {
		return nil, fmt.Errorf("%w: client_id required", externalidp.ErrInvalidConfig)
	}
	if cfg.ClientSecret == "" {
		return nil, fmt.Errorf("%w: client_secret required", externalidp.ErrInvalidConfig)
	}
	scopes, err := normalizeScopes(cfg.Scopes)
	if err != nil {
		return nil, err
	}
	cfg.Scopes = scopes
	if cfg.UsernameClaim == "" {
		cfg.UsernameClaim = defaultUsernameClaim
	}
	if !claimNameRe.MatchString(cfg.UsernameClaim) {
		return nil, fmt.Errorf("%w: username_claim must match %s", externalidp.ErrInvalidConfig, claimNameRe.String())
	}
	sum := sha256.New()
	sum.Write([]byte(strconv.FormatInt(idp.ID, 10)))
	sum.Write([]byte{0})
	sum.Write(idp.Config)
	return &provider{idp: idp, cfg: cfg, hc: hc, cache: cache, cacheKey: hex.EncodeToString(sum.Sum(nil))}, nil
}

// validateIssuer accepts only a plain https URL: the issuer is compared
// byte-for-byte with discovery and the token's iss, so anything decorative
// (query, fragment, userinfo) is a configuration error.
func validateIssuer(raw string) error {
	if raw == "" || len(raw) > maxIssuerLen {
		return fmt.Errorf("%w: issuer required", externalidp.ErrInvalidConfig)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: issuer is not a valid URL", externalidp.ErrInvalidConfig)
	}
	if u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("%w: issuer must be an https URL", externalidp.ErrInvalidConfig)
	}
	if u.User != nil || u.Fragment != "" || u.RawFragment != "" || u.RawQuery != "" || u.ForceQuery || strings.ContainsAny(raw, "?#") {
		return fmt.Errorf("%w: issuer must not carry userinfo, query or fragment", externalidp.ErrInvalidConfig)
	}
	return nil
}

func normalizeScopes(in []string) ([]string, error) {
	if len(in) == 0 {
		in = []string{"openid", "profile", "email"}
	}
	if len(in) > maxScopes {
		return nil, fmt.Errorf("%w: too many scopes", externalidp.ErrInvalidConfig)
	}
	out := []string{"openid"}
	seen := map[string]bool{"openid": true}
	for _, s := range in {
		if !scopeTokenRe.MatchString(s) {
			return nil, fmt.Errorf("%w: invalid scope", externalidp.ErrInvalidConfig)
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, nil
}

func (p *provider) Type() string { return externalidp.TypeOIDC }

func authFailed(reason string) error {
	return fmt.Errorf("%w: oidc: %s", externalidp.ErrAuthFailed, reason)
}

// discover returns the OP's endpoints and key set, from cache when fresh.
// Errors carry no upstream body: the library's own messages embed it.
func (p *provider) discover(ctx context.Context) (*discovered, error) {
	if d, failed, ok := p.cache.get(p.cacheKey); ok {
		if failed {
			return nil, authFailed("discovery failed recently")
		}
		return d, nil
	}
	d, err := p.fetchDiscovery(ctx)
	if err != nil {
		// Negative-cached so an unreachable OP does not cost an outbound call
		// (and up to httpTimeout) for every anonymous click on its button.
		p.cache.putFailure(p.cacheKey)
		return nil, err
	}
	p.cache.put(p.cacheKey, d)
	return d, nil
}

func (p *provider) fetchDiscovery(ctx context.Context) (*discovered, error) {
	wellKnown := strings.TrimSuffix(p.cfg.Issuer, "/") + zoidc.DiscoveryEndpoint
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnown, nil)
	if err != nil {
		return nil, authFailed("discovery request")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := p.hc.Do(req)
	if err != nil {
		return nil, authFailed("discovery unreachable")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, authFailed("discovery status " + strconv.Itoa(resp.StatusCode))
	}
	var doc zoidc.DiscoveryConfiguration
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		if errors.Is(err, errResponseTooLarge) {
			return nil, authFailed("discovery response too large")
		}
		return nil, authFailed("discovery malformed")
	}
	// OIDC Discovery §4.3: the document's issuer MUST equal the one we asked.
	if doc.Issuer != p.cfg.Issuer {
		return nil, authFailed("discovery issuer mismatch")
	}
	for _, ep := range []struct{ name, url string }{
		{"authorization_endpoint", doc.AuthorizationEndpoint},
		{"token_endpoint", doc.TokenEndpoint},
		{"jwks_uri", doc.JwksURI},
	} {
		if !isHTTPSURL(ep.url) {
			return nil, authFailed("discovery " + ep.name + " missing or not https")
		}
	}
	if doc.UserinfoEndpoint != "" && !isHTTPSURL(doc.UserinfoEndpoint) {
		return nil, authFailed("discovery userinfo_endpoint not https")
	}
	return &discovered{
		authURL:     doc.AuthorizationEndpoint,
		tokenURL:    doc.TokenEndpoint,
		userinfoURL: doc.UserinfoEndpoint,
		// Keys come only from the configured issuer's discovered jwks_uri; the
		// key set never follows a jku/x5u named by a token.
		keySet: rp.NewRemoteKeySet(p.hc, doc.JwksURI),
	}, nil
}

func isHTTPSURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil
}

// relyingParty builds a per-request OAuth client over the cached discovery,
// because the redirect URI is resolved per request. The ID token is verified
// separately (verifyIDToken) so the verifier carries this login's nonce.
func (p *provider) relyingParty(d *discovered, redirectURI string) (rp.RelyingParty, error) {
	return rp.NewRelyingPartyOAuth(&oauth2.Config{
		ClientID:     p.cfg.ClientID,
		ClientSecret: p.cfg.ClientSecret,
		Endpoint:     oauth2.Endpoint{AuthURL: d.authURL, TokenURL: d.tokenURL},
		RedirectURL:  redirectURI,
		Scopes:       p.cfg.Scopes,
	}, rp.WithHTTPClient(p.hc))
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (p *provider) Authorize(ctx context.Context, req *externalidp.AuthorizeRequest) (*externalidp.AuthorizeResponse, error) {
	d, err := p.discover(ctx)
	if err != nil {
		return nil, err
	}
	nonce, err := randomToken()
	if err != nil {
		return nil, fmt.Errorf("oidc: nonce: %w", err)
	}
	verifier, err := randomToken()
	if err != nil {
		return nil, fmt.Errorf("oidc: pkce: %w", err)
	}
	relying, err := p.relyingParty(d, req.RedirectURI)
	if err != nil {
		return nil, authFailed("client setup")
	}
	authURL := rp.AuthURL(req.State, relying,
		rp.WithCodeChallenge(zoidc.NewSHACodeChallenge(verifier)),
		rp.AuthURLOpt(rp.WithURLParam("nonce", nonce)),
	)
	return &externalidp.AuthorizeResponse{
		URL:            authURL,
		ConnectorState: map[string]string{stateNonce: nonce, statePKCE: verifier},
	}, nil
}

func (p *provider) Exchange(ctx context.Context, req *externalidp.CallbackRequest) (*externalidp.ExternalIdentity, error) {
	nonce := req.ConnectorState[stateNonce]
	verifier := req.ConnectorState[statePKCE]
	if nonce == "" || verifier == "" {
		return nil, authFailed("login state incomplete")
	}
	if req.Code == "" {
		return nil, authFailed("missing code")
	}
	d, err := p.discover(ctx)
	if err != nil {
		return nil, err
	}
	relying, err := p.relyingParty(d, req.RedirectURI)
	if err != nil {
		return nil, authFailed("client setup")
	}
	tokens, err := rp.CodeExchange[*zoidc.IDTokenClaims](ctx, req.Code, relying, rp.WithCodeVerifier(verifier))
	if err != nil {
		return nil, tokenError(err)
	}
	if tokens == nil || tokens.Token == nil || tokens.AccessToken == "" {
		return nil, authFailed("token response incomplete")
	}
	rawIDToken, _ := tokens.Extra("id_token").(string)
	if rawIDToken == "" {
		return nil, authFailed("token response has no id_token")
	}
	claims, err := p.verifyIDToken(ctx, d, tokens.AccessToken, rawIDToken, nonce)
	if err != nil {
		return nil, err
	}

	var info *zoidc.UserInfo
	if d.userinfoURL != "" {
		info, err = p.userinfo(ctx, d.userinfoURL, tokens.AccessToken)
		if err != nil {
			return nil, err
		}
		// OIDC Core §5.3.2: a userinfo response for another subject must be
		// discarded; here it fails the login.
		if info.Subject != claims.Subject {
			return nil, authFailed("userinfo sub mismatch")
		}
	}
	return p.identity(claims, info)
}

func (p *provider) verifyIDToken(ctx context.Context, d *discovered, accessToken, rawIDToken, nonce string) (*zoidc.IDTokenClaims, error) {
	v := rp.NewIDTokenVerifier(p.cfg.Issuer, p.cfg.ClientID, d.keySet,
		rp.WithSupportedSigningAlgorithms(allowedAlgs...),
		rp.WithNonce(func(context.Context) string { return nonce }),
		rp.WithIssuedAtOffset(clockSkew),
	)
	claims, err := rp.VerifyTokens[*zoidc.IDTokenClaims](ctx, accessToken, rawIDToken, v)
	if err != nil {
		return nil, authFailed("id_token rejected (" + verifyReason(err) + ")")
	}
	return claims, nil
}

// verifyReason names the failed check without the library's message, which
// can quote token contents.
func verifyReason(err error) string {
	reasons := []struct {
		target error
		name   string
	}{
		{zoidc.ErrSignatureUnsupportedAlg, "alg"},
		{zoidc.ErrSignatureInvalid, "signature"},
		{zoidc.ErrSignatureInvalidPayload, "signature"},
		{zoidc.ErrSignatureMissing, "signature"},
		{zoidc.ErrSignatureMultiple, "signature"},
		{zoidc.ErrIssuerInvalid, "iss"},
		{zoidc.ErrAudience, "aud"},
		{zoidc.ErrAzpMissing, "azp"},
		{zoidc.ErrAzpInvalid, "azp"},
		{zoidc.ErrExpired, "exp"},
		{zoidc.ErrIatMissing, "iat"},
		{zoidc.ErrIatInFuture, "iat"},
		{zoidc.ErrNonceInvalid, "nonce"},
		{zoidc.ErrAtHash, "at_hash"},
		{zoidc.ErrSubjectMissing, "sub"},
		{zoidc.ErrParse, "malformed"},
	}
	for _, r := range reasons {
		if errors.Is(err, r.target) {
			return r.name
		}
	}
	return "invalid"
}

// tokenError keeps the OAuth error code when it is a plain code; the
// description and body are upstream text and stay out.
func tokenError(err error) error {
	var re *oauth2.RetrieveError
	if errors.As(err, &re) && oauthCodeRe.MatchString(re.ErrorCode) {
		return authFailed("token endpoint error " + re.ErrorCode)
	}
	if errors.Is(err, errResponseTooLarge) {
		return authFailed("token response too large")
	}
	return authFailed("token exchange failed")
}

func (p *provider) userinfo(ctx context.Context, endpoint, accessToken string) (*zoidc.UserInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, authFailed("userinfo request")
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := p.hc.Do(req)
	if err != nil {
		return nil, authFailed("userinfo unreachable")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, authFailed("userinfo status " + strconv.Itoa(resp.StatusCode))
	}
	body, err := io.ReadAll(resp.Body)
	if errors.Is(err, errResponseTooLarge) {
		return nil, authFailed("userinfo response too large")
	}
	if err != nil {
		return nil, authFailed("userinfo unreadable")
	}
	// Signed or encrypted userinfo (application/jwt) is not supported; it
	// fails to decode here and the login fails closed.
	var info zoidc.UserInfo
	if err := json.Unmarshal(body, &info); err != nil || info.Subject == "" {
		return nil, authFailed("userinfo malformed")
	}
	return &info, nil
}

// identity maps verified claims onto the framework's identity. The ID token
// wins over userinfo where both carry a value.
func (p *provider) identity(claims *zoidc.IDTokenClaims, info *zoidc.UserInfo) (*externalidp.ExternalIdentity, error) {
	externalID, err := externalIDFor(p.cfg.Issuer, claims.Subject)
	if err != nil {
		return nil, err
	}
	var infoClaims map[string]any
	if info != nil {
		infoClaims = info.Claims
	}

	username := stringClaim(claims.Claims, p.cfg.UsernameClaim)
	if username == "" {
		username = stringClaim(infoClaims, p.cfg.UsernameClaim)
	}
	if username == "" {
		username = claims.PreferredUsername
	}
	if username == "" && info != nil {
		username = info.PreferredUsername
	}
	if username == "" {
		username = claims.Subject
	}

	displayName := claims.Name
	if displayName == "" && info != nil {
		displayName = info.Name
	}
	if displayName == "" {
		displayName = username
	}

	// Email and its verified flag are taken as a pair from one source. An
	// unverified address must not reach a new account or an account-link
	// offer: whoever controls the OP account could have typed anyone's.
	email, verified := claims.Email, bool(claims.EmailVerified)
	if email == "" && info != nil {
		email, verified = info.Email, bool(info.EmailVerified)
	}
	if !verified && !p.cfg.TrustUnverifiedEmail {
		email = ""
	}

	return &externalidp.ExternalIdentity{
		ProviderType: externalidp.TypeOIDC,
		ProviderID:   p.idp.Code,
		ExternalID:   externalID,
		Username:     username,
		DisplayName:  displayName,
		Email:        email,
		// Raw keeps the unprefixed sub and iss for admins.
		Raw: boundedRaw(claims.Claims, infoClaims),
	}, nil
}

// externalIDFor derives the stable binding key for (issuer, sub). A sub too
// long for the column fails the login: truncating would make two subjects
// share one binding.
func externalIDFor(issuer, sub string) (string, error) {
	if sub == "" || len(sub) > maxSubLen {
		return "", authFailed("sub empty or longer than " + strconv.Itoa(maxSubLen) + " bytes")
	}
	tag := sha256.Sum256([]byte(issuer))
	return hex.EncodeToString(tag[:])[:issuerTagLen] + ":" + sub, nil
}

func stringClaim(m map[string]any, name string) string {
	s, _ := m[name].(string)
	return s
}

// rawExcluded are ID-token claims that bind the token to this login or to the
// access token; they mean nothing once stored.
var rawExcluded = map[string]bool{"nonce": true, "at_hash": true, "c_hash": true}

// boundedRaw merges the claim sets (ID token first) under the Raw bounds,
// dropping any value too large to be a profile attribute.
func boundedRaw(sets ...map[string]any) map[string]any {
	out := make(map[string]any)
	for _, set := range sets {
		keys := make([]string, 0, len(set))
		for k := range set {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if len(out) >= maxRawKeys {
				return out
			}
			if _, dup := out[k]; dup || rawExcluded[k] || len(k) > 64 {
				continue
			}
			b, err := json.Marshal(set[k])
			if err != nil || len(b) > maxRawValueBytes {
				continue
			}
			out[k] = set[k]
		}
	}
	return out
}
