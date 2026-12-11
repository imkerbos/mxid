package oidcop

// OAuth Client ID Metadata Documents (draft-ietf-oauth-client-id-metadata-document),
// the client registration the MCP authorization spec asks servers for.
//
// A client's client_id is an https URL that serves its metadata. MXID only
// accepts such a client after an administrator registers that URL as an OIDC
// app: access policy, resource allowlist, consent and audit then hang off the
// app exactly as for any other client, and an unregistered URL never causes a
// fetch — so an anonymous authorize request cannot point the server at a host
// of its choosing. What the document supplies is what the client owns: its
// redirect URIs, its token endpoint auth method and, for private_key_jwt, its
// public keys.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/imkerbos/mxid/pkg/safehttp"
)

const (
	// maxClientIDURLLen is the app table's client_id column width.
	maxClientIDURLLen = 128
	// The draft recommends at most 5 KB; a larger document is an error.
	cimdMaxBytes     = 5 << 10
	cimdFetchTimeout = 5 * time.Second
	// Cache lifetime follows Cache-Control max-age within these bounds.
	cimdMinTTL     = 5 * time.Minute
	cimdDefaultTTL = time.Hour
	cimdMaxTTL     = 24 * time.Hour
	// How long a valid document is still used when a refresh fails
	// transiently (network, 5xx): an outage at the client's host must not log
	// out every user of that client.
	cimdStaleFor = 7 * 24 * time.Hour
	// After any failed fetch the URL is not fetched again for this long.
	cimdFailBackoff = 30 * time.Second

	cimdMaxRedirectURIs = 20
	cimdMaxRedirectLen  = 2048
	cimdMaxKeys         = 10
	cimdMaxNameLen      = 200
)

// clientMetadata is a validated metadata document, reduced to what the engine
// uses. AuthMethod is the one MXID selected: "none" or "private_key_jwt".
type clientMetadata struct {
	ClientID     string              `json:"client_id"`
	ClientName   string              `json:"client_name,omitempty"`
	RedirectURIs []string            `json:"redirect_uris"`
	GrantTypes   []string            `json:"grant_types"`
	AuthMethod   string              `json:"auth_method"`
	JWKS         *jose.JSONWebKeySet `json:"jwks,omitempty"`
}

// metadataError carries a reason safe to show an administrator; the cause,
// which may name addresses, goes to the server log only.
type metadataError struct {
	reason    string
	transient bool
	cause     error
}

func (e *metadataError) Error() string { return e.reason }
func (e *metadataError) Unwrap() error { return e.cause }

func rejectMetadata(format string, args ...any) error {
	return &metadataError{reason: "client metadata document rejected: " + fmt.Sprintf(format, args...)}
}

func isTransient(err error) bool {
	var me *metadataError
	return errors.As(err, &me) && me.transient
}

// isClientIDURL reports whether a client_id names a metadata document. MXID's
// generated client ids never start with a scheme.
func isClientIDURL(clientID string) bool { return strings.HasPrefix(clientID, "https://") }

// validateClientIDURL enforces the draft's client identifier rules (§3), plus
// no query (the draft discourages one) and the column width.
func validateClientIDURL(s string) error {
	bad := func(why string) error { return &metadataError{reason: "invalid client_id URL: " + why} }
	if len(s) > maxClientIDURLLen {
		return bad(fmt.Sprintf("longer than %d characters", maxClientIDURLLen))
	}
	if !isClientIDURL(s) {
		return bad("must start with https://")
	}
	if strings.ContainsAny(s, "#?") {
		return bad("must not contain a query or fragment")
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return bad("not a valid URL")
	}
	if u.User != nil {
		return bad("must not contain user information")
	}
	if u.Path == "" || u.Path == "/" {
		return bad("must contain a path")
	}
	for seg := range strings.SplitSeq(strings.TrimPrefix(u.EscapedPath(), "/"), "/") {
		if dec, err := url.PathUnescape(seg); err != nil || dec == "." || dec == ".." {
			return bad("must not contain dot path segments")
		}
	}
	return nil
}

type cimdDocument struct {
	ClientID                 string          `json:"client_id"`
	ClientName               string          `json:"client_name"`
	RedirectURIs             []string        `json:"redirect_uris"`
	GrantTypes               []string        `json:"grant_types"`
	ResponseTypes            []string        `json:"response_types"`
	TokenEndpointAuthMethod  string          `json:"token_endpoint_auth_method"`
	TokenEndpointAuthMethods []string        `json:"token_endpoint_auth_methods_supported"`
	JWKS                     json.RawMessage `json:"jwks"`
	JWKSURI                  string          `json:"jwks_uri"`
}

var sharedSecretAuthMethods = []string{"client_secret_post", "client_secret_basic", "client_secret_jwt"}

// parseClientMetadata validates a fetched document for clientID.
func parseClientMetadata(clientID string, body []byte) (*clientMetadata, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, rejectMetadata("not a JSON object")
	}
	for _, k := range []string{"client_secret", "client_secret_expires_at"} {
		if _, ok := raw[k]; ok {
			return nil, rejectMetadata("%s is not allowed", k)
		}
	}
	var doc cimdDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, rejectMetadata("malformed field")
	}
	// Simple string comparison, no normalisation (§4).
	if doc.ClientID != clientID {
		return nil, rejectMetadata("client_id does not match the document URL")
	}

	method, err := selectAuthMethod(doc)
	if err != nil {
		return nil, err
	}
	md := &clientMetadata{ClientID: clientID, AuthMethod: method}
	if method == "private_key_jwt" {
		if md.JWKS, err = parseDocumentJWKS(doc); err != nil {
			return nil, err
		}
	}

	if len(doc.RedirectURIs) == 0 || len(doc.RedirectURIs) > cimdMaxRedirectURIs {
		return nil, rejectMetadata("redirect_uris must list 1-%d URIs", cimdMaxRedirectURIs)
	}
	for _, r := range doc.RedirectURIs {
		if err := validateDocumentRedirectURI(r); err != nil {
			return nil, err
		}
	}
	md.RedirectURIs = doc.RedirectURIs

	// RFC 7591 defaults; only the code flow and refresh are offered, and a
	// client that cannot use the code flow has nothing it can do here.
	grants := doc.GrantTypes
	if len(grants) == 0 {
		grants = []string{"authorization_code"}
	}
	for _, g := range grants {
		if (g == "authorization_code" || g == "refresh_token") && !slices.Contains(md.GrantTypes, g) {
			md.GrantTypes = append(md.GrantTypes, g)
		}
	}
	if !slices.Contains(md.GrantTypes, "authorization_code") {
		return nil, rejectMetadata("grant_types must include authorization_code")
	}
	if len(doc.ResponseTypes) > 0 && !slices.Contains(doc.ResponseTypes, "code") {
		return nil, rejectMetadata("response_types must include code")
	}

	md.ClientName = strings.TrimSpace(doc.ClientName)
	if utf8.RuneCountInString(md.ClientName) > cimdMaxNameLen {
		md.ClientName = string([]rune(md.ClientName)[:cimdMaxNameLen])
	}
	return md, nil
}

// selectAuthMethod applies §4.1/§5: shared secrets are forbidden outright,
// nothing declared means "none", and MXID picks the first method it supports.
func selectAuthMethod(doc cimdDocument) (string, error) {
	single, list := doc.TokenEndpointAuthMethod, doc.TokenEndpointAuthMethods
	for _, m := range append(slices.Clone(list), single) {
		if slices.Contains(sharedSecretAuthMethods, m) {
			return "", rejectMetadata("shared-secret auth method %s is not allowed", m)
		}
	}
	if single != "" && len(list) > 0 && !slices.Contains(list, single) {
		return "", rejectMetadata("token_endpoint_auth_method is not in token_endpoint_auth_methods_supported")
	}
	supported := func(m string) bool { return m == "none" || m == "private_key_jwt" }
	switch {
	case single != "":
		if !supported(single) {
			return "", rejectMetadata("unsupported token_endpoint_auth_method %s", single)
		}
		return single, nil
	case len(list) > 0:
		for _, m := range list {
			if supported(m) {
				return m, nil
			}
		}
		return "", rejectMetadata("no supported token_endpoint_auth_methods_supported value")
	default:
		return "none", nil
	}
}

// parseDocumentJWKS accepts inline public keys only. jwks_uri is refused: the
// server does not fetch a key URL the client chose, and a client registered by
// URL is no exception — the administrator approved the document URL, not
// whatever it points to.
func parseDocumentJWKS(doc cimdDocument) (*jose.JSONWebKeySet, error) {
	hasInline := len(doc.JWKS) > 0 && string(doc.JWKS) != "null"
	if hasInline && doc.JWKSURI != "" {
		return nil, rejectMetadata("jwks and jwks_uri must not both be present")
	}
	if !hasInline {
		return nil, rejectMetadata("private_key_jwt needs an inline jwks (jwks_uri is not supported)")
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(doc.JWKS, &set); err != nil {
		return nil, rejectMetadata("jwks is not a valid JWK set")
	}
	if len(set.Keys) == 0 || len(set.Keys) > cimdMaxKeys {
		return nil, rejectMetadata("jwks must hold 1-%d keys", cimdMaxKeys)
	}
	for _, k := range set.Keys {
		if !k.Valid() || !k.IsPublic() {
			return nil, rejectMetadata("jwks must hold valid public keys only")
		}
	}
	return &set, nil
}

// validateDocumentRedirectURI allows https, and http on a loopback host for
// native clients (RFC 8252 §7.3). Custom schemes are not accepted.
func validateDocumentRedirectURI(r string) error {
	if len(r) > cimdMaxRedirectLen || strings.Contains(r, "#") {
		return rejectMetadata("invalid redirect_uri")
	}
	u, err := url.Parse(r)
	if err != nil || u.Host == "" || u.User != nil {
		return rejectMetadata("invalid redirect_uri")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return rejectMetadata("redirect_uri must be https, or http on a loopback host")
}

// metadataFetch retrieves a document. maxAge is the Cache-Control lifetime
// (0 when none was given).
type metadataFetch func(ctx context.Context, url string) (body []byte, maxAge time.Duration, err error)

// safeMetadataFetch fetches through the SSRF-guarded client: special-use and
// internal addresses are refused at dial time (DNS-rebinding safe), redirects
// are not followed (§6), only https is used, nothing identifying is sent.
func safeMetadataFetch() metadataFetch {
	client := safehttp.New(safehttp.WithTimeout(cimdFetchTimeout), safehttp.WithMaxRedirects(0))
	return metadataFetchVia(client.Do)
}

// metadataFetchVia classifies the response of do. Split from the client so
// the classification is testable against a local server, which the SSRF guard
// rightly refuses to reach.
func metadataFetchVia(do func(*http.Request) (*http.Response, error)) metadataFetch {
	return func(ctx context.Context, rawURL string) ([]byte, time.Duration, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, 0, rejectMetadata("invalid URL")
		}
		req.Header.Set("Accept", "application/json")
		resp, err := do(req)
		if err != nil {
			switch {
			case errors.Is(err, safehttp.ErrTooManyRedirects):
				return nil, 0, &metadataError{reason: "client metadata document rejected: the URL redirects", cause: err}
			case errors.Is(err, safehttp.ErrDisallowedAddress), errors.Is(err, safehttp.ErrDisallowedScheme):
				return nil, 0, &metadataError{reason: "client metadata document rejected: the host is not allowed", cause: err}
			}
			return nil, 0, &metadataError{reason: "client metadata document could not be fetched", transient: true, cause: err}
		}
		defer resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusOK:
		case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests:
			return nil, 0, &metadataError{reason: fmt.Sprintf("client metadata document could not be fetched (HTTP %d)", resp.StatusCode), transient: true}
		default:
			return nil, 0, rejectMetadata("HTTP %d", resp.StatusCode)
		}
		mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if mt != "application/json" && !(strings.HasPrefix(mt, "application/") && strings.HasSuffix(mt, "+json")) {
			return nil, 0, rejectMetadata("content type is not JSON")
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, cimdMaxBytes+1))
		if err != nil {
			return nil, 0, &metadataError{reason: "client metadata document could not be fetched", transient: true, cause: err}
		}
		if len(body) > cimdMaxBytes {
			return nil, 0, rejectMetadata("larger than %d bytes", cimdMaxBytes)
		}
		return body, cacheMaxAge(resp.Header.Get("Cache-Control")), nil
	}
}

// cacheMaxAge reads max-age; no-store / no-cache ask for the shortest life.
func cacheMaxAge(h string) time.Duration {
	for part := range strings.SplitSeq(h, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		switch {
		case part == "no-store" || part == "no-cache":
			return time.Nanosecond
		case strings.HasPrefix(part, "max-age="):
			if n, err := strconv.Atoi(strings.TrimPrefix(part, "max-age=")); err == nil && n >= 0 {
				return time.Duration(n) * time.Second
			}
		}
	}
	return 0
}

func clampTTL(maxAge time.Duration) time.Duration {
	if maxAge <= 0 {
		return cimdDefaultTTL
	}
	return min(max(maxAge, cimdMinTTL), cimdMaxTTL)
}

// ClientMetadataResolver fetches, validates and caches metadata documents.
type ClientMetadataResolver struct {
	rdb    *redis.Client
	fetch  metadataFetch
	logger *zap.Logger
	now    func() time.Time
}

// NewClientMetadataResolver builds the production resolver. logger may be nil.
func NewClientMetadataResolver(rdb *redis.Client, logger *zap.Logger) *ClientMetadataResolver {
	return newClientMetadataResolver(rdb, logger, safeMetadataFetch())
}

func newClientMetadataResolver(rdb *redis.Client, logger *zap.Logger, fetch metadataFetch) *ClientMetadataResolver {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &ClientMetadataResolver{rdb: rdb, fetch: fetch, logger: logger, now: time.Now}
}

type cachedMetadata struct {
	Meta       clientMetadata `json:"meta"`
	FreshUntil time.Time      `json:"fresh_until"`
}

func cimdKey(prefix, clientID string) string {
	sum := sha256.Sum256([]byte(clientID))
	return "oidc:cimd:" + prefix + ":" + hex.EncodeToString(sum[:])
}

// Verify fetches and validates the document now, bypassing the cache. The
// console calls it before an app is registered under the URL.
func (r *ClientMetadataResolver) Verify(ctx context.Context, clientID string) error {
	if err := validateClientIDURL(clientID); err != nil {
		return err
	}
	md, ttl, err := r.fetchAndParse(ctx, clientID)
	if err != nil {
		r.logFailure(clientID, err)
		return err
	}
	r.store(ctx, md, ttl)
	return nil
}

// Metadata returns the client's validated document, fetching it when the
// cached copy is no longer fresh.
//
// A transient failure falls back to the last valid copy for up to
// cimdStaleFor. Anything else — a document that changed into something
// invalid, a client_id that no longer matches — drops the copy, so the client
// stops working at once, refresh tokens included (the draft asks for that on
// a client_id mismatch). Failures are never cached, only backed off.
func (r *ClientMetadataResolver) Metadata(ctx context.Context, clientID string) (*clientMetadata, error) {
	if err := validateClientIDURL(clientID); err != nil {
		return nil, err
	}
	cached := r.load(ctx, clientID)
	if cached != nil && r.now().Before(cached.FreshUntil) {
		return &cached.Meta, nil
	}
	if r.backingOff(ctx, clientID) {
		if cached != nil {
			return &cached.Meta, nil
		}
		return nil, &metadataError{reason: "client metadata document unavailable", transient: true}
	}
	md, ttl, err := r.fetchAndParse(ctx, clientID)
	if err != nil {
		r.logFailure(clientID, err)
		r.setBackoff(ctx, clientID)
		if isTransient(err) && cached != nil {
			return &cached.Meta, nil
		}
		if !isTransient(err) {
			r.drop(ctx, clientID)
		}
		return nil, err
	}
	if cached != nil && !sameMetadata(&cached.Meta, md) {
		r.logger.Warn("oidc client metadata document changed",
			zap.String("client_id", clientID),
			zap.Strings("redirect_uris", md.RedirectURIs),
			zap.String("auth_method", md.AuthMethod))
	}
	r.store(ctx, md, ttl)
	return md, nil
}

func (r *ClientMetadataResolver) fetchAndParse(ctx context.Context, clientID string) (*clientMetadata, time.Duration, error) {
	body, maxAge, err := r.fetch(ctx, clientID)
	if err != nil {
		return nil, 0, err
	}
	md, err := parseClientMetadata(clientID, body)
	if err != nil {
		return nil, 0, err
	}
	return md, clampTTL(maxAge), nil
}

func sameMetadata(a, b *clientMetadata) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

func (r *ClientMetadataResolver) logFailure(clientID string, err error) {
	r.logger.Warn("oidc client metadata document refused",
		zap.String("client_id", clientID), zap.Bool("transient", isTransient(err)), zap.Error(errors.Unwrap(err)), zap.String("reason", err.Error()))
}

// Redis errors degrade to "not cached": the document is fetched again, which
// is slower but never trusts anything unvalidated.
func (r *ClientMetadataResolver) load(ctx context.Context, clientID string) *cachedMetadata {
	if r.rdb == nil {
		return nil
	}
	b, err := r.rdb.Get(ctx, cimdKey("doc", clientID)).Bytes()
	if err != nil {
		return nil
	}
	var c cachedMetadata
	if json.Unmarshal(b, &c) != nil || c.Meta.ClientID != clientID {
		return nil
	}
	return &c
}

func (r *ClientMetadataResolver) store(ctx context.Context, md *clientMetadata, ttl time.Duration) {
	if r.rdb == nil {
		return
	}
	b, err := json.Marshal(cachedMetadata{Meta: *md, FreshUntil: r.now().Add(ttl)})
	if err != nil {
		return
	}
	_ = r.rdb.Set(ctx, cimdKey("doc", md.ClientID), b, ttl+cimdStaleFor).Err()
}

func (r *ClientMetadataResolver) drop(ctx context.Context, clientID string) {
	if r.rdb != nil {
		_ = r.rdb.Del(ctx, cimdKey("doc", clientID)).Err()
	}
}

func (r *ClientMetadataResolver) backingOff(ctx context.Context, clientID string) bool {
	if r.rdb == nil {
		return false
	}
	n, err := r.rdb.Exists(ctx, cimdKey("fail", clientID)).Result()
	return err == nil && n > 0
}

func (r *ClientMetadataResolver) setBackoff(ctx context.Context, clientID string) {
	if r.rdb != nil {
		_ = r.rdb.Set(ctx, cimdKey("fail", clientID), "1", cimdFailBackoff).Err()
	}
}
