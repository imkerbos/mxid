package oidc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
)

const (
	testClientID     = "mxid-client"
	testClientSecret = "client-secret-DO-NOT-LEAK-7f3a-0123456789"
	testAccessToken  = "access-token-DO-NOT-LEAK-91bc"
	testSubject      = "op-user-123"
)

// fakeOP is an in-test OpenID Provider on a loopback TLS server. Knobs let a
// test break one thing at a time.
type fakeOP struct {
	t   *testing.T
	srv *httptest.Server

	rsaKey *rsa.PrivateKey
	ecKey  *ecdsa.PrivateKey
	kid    string

	mu    sync.Mutex
	codes map[string]codeGrant

	// knobs
	discoveryIssuer string         // "" = srv.URL
	discoveryBody   []byte         // non-nil replaces the document
	jwksBody        []byte         // non-nil replaces the JWKS
	tokenStatus     int            // non-zero forces this status with tokenBody
	tokenBody       []byte         // raw token response when set
	noUserinfo      bool           // omit userinfo_endpoint
	userinfoSub     string         // "" = same as id token
	userinfoBody    []byte         // non-nil replaces userinfo
	userinfoClaims  map[string]any // extra userinfo claims
	mutateClaims    func(map[string]any)
	sign            func(claims map[string]any) string // nil = RS256 with kid

	discoveryCalls atomic.Int32
	tokenCalls     atomic.Int32
	lastVerifierOK atomic.Bool
	lastTokenForm  atomic.Value // string
	lastNonce      atomic.Value // string, from the last authorize URL granted
	lastVerifier   atomic.Value // string, from the last token request
}

type codeGrant struct {
	challenge, method, nonce, redirectURI string
}

func newFakeOP(t *testing.T) *fakeOP {
	t.Helper()
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	op := &fakeOP{t: t, rsaKey: rk, ecKey: ek, kid: "k1", codes: map[string]codeGrant{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", op.discovery)
	mux.HandleFunc("/jwks", op.jwks)
	mux.HandleFunc("/token", op.token)
	mux.HandleFunc("/userinfo", op.userinfo)
	op.srv = httptest.NewTLSServer(mux)
	t.Cleanup(op.srv.Close)
	return op
}

func (op *fakeOP) issuer() string { return op.srv.URL }

// client is the test-seam client: trusts the fake OP's certificate and keeps
// the production body cap.
func (op *fakeOP) client() *http.Client {
	c, err := cappedClient(op.srv.Client())
	if err != nil {
		op.t.Fatal(err)
	}
	return c
}

func (op *fakeOP) discovery(w http.ResponseWriter, _ *http.Request) {
	op.discoveryCalls.Add(1)
	if op.discoveryBody != nil {
		_, _ = w.Write(op.discoveryBody)
		return
	}
	iss := op.discoveryIssuer
	if iss == "" {
		iss = op.issuer()
	}
	doc := map[string]any{
		"issuer":                                iss,
		"authorization_endpoint":                op.issuer() + "/authorize",
		"token_endpoint":                        op.issuer() + "/token",
		"jwks_uri":                              op.issuer() + "/jwks",
		"id_token_signing_alg_values_supported": []string{"RS256", "HS256", "none"},
	}
	if !op.noUserinfo {
		doc["userinfo_endpoint"] = op.issuer() + "/userinfo"
	}
	_ = json.NewEncoder(w).Encode(doc)
}

func (op *fakeOP) jwks(w http.ResponseWriter, _ *http.Request) {
	if op.jwksBody != nil {
		_, _ = w.Write(op.jwksBody)
		return
	}
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &op.rsaKey.PublicKey, KeyID: op.kid, Algorithm: "RS256", Use: "sig"},
		{Key: &op.ecKey.PublicKey, KeyID: "ec1", Algorithm: "ES256", Use: "sig"},
	}}
	_ = json.NewEncoder(w).Encode(set)
}

// grant simulates the user authenticating at the OP: it reads the authorize
// URL our provider produced and binds a code to its challenge and nonce.
func (op *fakeOP) grant(authURL string) string {
	op.t.Helper()
	q := mustQuery(op.t, authURL)
	code := "code-" + randHex(op.t)
	op.lastNonce.Store(q.Get("nonce"))
	op.mu.Lock()
	op.codes[code] = codeGrant{
		challenge: q.Get("code_challenge"), method: q.Get("code_challenge_method"),
		nonce: q.Get("nonce"), redirectURI: q.Get("redirect_uri"),
	}
	op.mu.Unlock()
	return code
}

func (op *fakeOP) token(w http.ResponseWriter, r *http.Request) {
	op.tokenCalls.Add(1)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	op.lastTokenForm.Store(r.PostForm.Encode())
	op.lastVerifier.Store(r.PostForm.Get("code_verifier"))
	if op.tokenStatus != 0 {
		if strings.HasPrefix(string(op.tokenBody), "{") {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(op.tokenStatus)
		_, _ = w.Write(op.tokenBody)
		return
	}
	if op.tokenBody != nil {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(op.tokenBody)
		return
	}
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id != testClientID || secret != testClientSecret {
		oauthError(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	op.mu.Lock()
	g, found := op.codes[r.PostForm.Get("code")]
	delete(op.codes, r.PostForm.Get("code"))
	op.mu.Unlock()
	if !found || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("redirect_uri") != g.redirectURI {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	ok = g.method == "S256" && zoidc.VerifyCodeChallenge(
		&zoidc.CodeChallenge{Challenge: g.challenge, Method: zoidc.CodeChallengeMethodS256},
		r.PostForm.Get("code_verifier"))
	op.lastVerifierOK.Store(ok)
	if !ok {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	now := time.Now()
	claims := map[string]any{
		"iss":                op.issuer(),
		"sub":                testSubject,
		"aud":                []string{testClientID},
		"exp":                now.Add(5 * time.Minute).Unix(),
		"iat":                now.Unix(),
		"nonce":              g.nonce,
		"email":              "alice@example.com",
		"email_verified":     true,
		"preferred_username": "alice",
		"name":               "Alice Example",
		"department":         "eng",
	}
	if op.mutateClaims != nil {
		op.mutateClaims(claims)
	}
	sign := op.sign
	if sign == nil {
		sign = op.signRS256
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": testAccessToken,
		"token_type":   "Bearer",
		"expires_in":   300,
		"id_token":     sign(claims),
	})
}

func (op *fakeOP) userinfo(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+testAccessToken {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if op.userinfoBody != nil {
		_, _ = w.Write(op.userinfoBody)
		return
	}
	sub := op.userinfoSub
	if sub == "" {
		sub = testSubject
	}
	out := map[string]any{"sub": sub, "locale_hint": "en"}
	for k, v := range op.userinfoClaims {
		out[k] = v
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func oauthError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	// The description carries secret-looking text: it must never surface.
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error": code, "error_description": "upstream says " + testClientSecret,
	})
}

func (op *fakeOP) signWith(alg jose.SignatureAlgorithm, key any, kid string, claims map[string]any) string {
	op.t.Helper()
	opts := (&jose.SignerOptions{}).WithType("JWT")
	if kid != "" {
		opts = opts.WithHeader("kid", kid)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	if err != nil {
		op.t.Fatal(err)
	}
	payload, _ := json.Marshal(claims)
	jws, err := signer.Sign(payload)
	if err != nil {
		op.t.Fatal(err)
	}
	s, err := jws.CompactSerialize()
	if err != nil {
		op.t.Fatal(err)
	}
	return s
}

func (op *fakeOP) signRS256(claims map[string]any) string {
	return op.signWith(jose.RS256, op.rsaKey, op.kid, claims)
}

// unsignedToken builds an alg=none JWT, which go-jose will not produce.
func unsignedToken(claims map[string]any) string {
	h, _ := json.Marshal(map[string]string{"alg": "none", "typ": "JWT"})
	p, _ := json.Marshal(claims)
	return base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p) + "."
}

// padded returns a valid JSON object larger than maxResponseBody, so only the
// size cap (not a parse error) can refuse it.
func padded(fields map[string]any) []byte {
	fields["padding"] = strings.Repeat("x", maxResponseBody+16)
	b, _ := json.Marshal(fields)
	return b
}

func (c *discoveryCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
