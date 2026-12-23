package oidc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/redis/go-redis/v9"
	zoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"gorm.io/datatypes"
	"gorm.io/gorm"

	"github.com/imkerbos/mxid/pkg/externalidp"
)

const testRedirect = "https://mxid.example.com/api/v1/portal-public/auth/external/corp/callback"

func randHex(t *testing.T) string {
	t.Helper()
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func mustQuery(t *testing.T, raw string) url.Values {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return u.Query()
}

func idpRow(t *testing.T, cfg map[string]any) *externalidp.ExternalIDP {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &externalidp.ExternalIDP{ID: 4242, TenantID: 42, Type: externalidp.TypeOIDC, Code: "corp", Status: externalidp.StatusEnabled, Config: datatypes.JSON(raw)}
}

func (op *fakeOP) config(extra map[string]any) map[string]any {
	cfg := map[string]any{"issuer": op.issuer(), "client_id": testClientID, "client_secret": testClientSecret}
	for k, v := range extra {
		cfg[k] = v
	}
	return cfg
}

func (op *fakeOP) provider(t *testing.T, extra map[string]any) *provider {
	t.Helper()
	p, err := build(idpRow(t, op.config(extra)), op.client(), newDiscoveryCache(discoveryTTL, discoveryCacheMax))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	return p
}

// login runs Authorize → OP grant → Exchange and returns the result.
func (op *fakeOP) login(t *testing.T, p *provider) (*externalidp.ExternalIdentity, error) {
	t.Helper()
	ctx := context.Background()
	auth, err := p.Authorize(ctx, &externalidp.AuthorizeRequest{State: "st-" + randHex(t), RedirectURI: testRedirect})
	if err != nil {
		return nil, err
	}
	code := op.grant(auth.URL)
	return p.Exchange(ctx, &externalidp.CallbackRequest{Code: code, RedirectURI: testRedirect, ConnectorState: auth.ConnectorState})
}

// assertClean fails if any secret material, or the last login's nonce or
// PKCE verifier, appears in s.
func assertClean(t *testing.T, op *fakeOP, what, s string) {
	t.Helper()
	secrets := []string{testClientSecret, testAccessToken, "code-", "eyJ"}
	for _, v := range []any{op.lastNonce.Load(), op.lastVerifier.Load()} {
		if str, _ := v.(string); str != "" {
			secrets = append(secrets, str)
		}
	}
	for _, secret := range secrets {
		if strings.Contains(s, secret) {
			t.Fatalf("%s leaks %q: %s", what, secret, s)
		}
	}
}

func TestHappyPath(t *testing.T) {
	op := newFakeOP(t)
	p := op.provider(t, nil)
	ctx := context.Background()

	auth, err := p.Authorize(ctx, &externalidp.AuthorizeRequest{State: "state-abc", RedirectURI: testRedirect})
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	q := mustQuery(t, auth.URL)
	if !strings.HasPrefix(auth.URL, op.issuer()+"/authorize?") {
		t.Fatalf("authorize URL not from discovery: %s", auth.URL)
	}
	checks := map[string]string{
		"response_type":         "code",
		"client_id":             testClientID,
		"redirect_uri":          testRedirect,
		"state":                 "state-abc",
		"scope":                 "openid profile email",
		"code_challenge_method": "S256",
	}
	for k, want := range checks {
		if got := q.Get(k); got != want {
			t.Fatalf("authorize %s = %q, want %q", k, got, want)
		}
	}
	nonce, verifier := auth.ConnectorState[stateNonce], auth.ConnectorState[statePKCE]
	if len(nonce) < 43 || len(verifier) < 43 || q.Get("nonce") != nonce {
		t.Fatalf("nonce/verifier wrong: url nonce %q, state %v", q.Get("nonce"), auth.ConnectorState)
	}
	if q.Get("code_challenge") != zoidc.NewSHACodeChallenge(verifier) {
		t.Fatal("code_challenge is not S256 of the stored verifier")
	}
	if strings.Contains(auth.URL, verifier) || strings.Contains(auth.URL, testClientSecret) {
		t.Fatal("authorize URL carries the verifier or the secret")
	}

	// A second login gets a fresh nonce and verifier.
	auth2, err := p.Authorize(ctx, &externalidp.AuthorizeRequest{State: "state-def", RedirectURI: testRedirect})
	if err != nil {
		t.Fatal(err)
	}
	if auth2.ConnectorState[stateNonce] == nonce || auth2.ConnectorState[statePKCE] == verifier {
		t.Fatal("nonce or verifier reused across logins")
	}

	code := op.grant(auth.URL)
	id, err := p.Exchange(ctx, &externalidp.CallbackRequest{Code: code, RedirectURI: testRedirect, ConnectorState: auth.ConnectorState})
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if !op.lastVerifierOK.Load() {
		t.Fatal("token endpoint did not receive a matching code_verifier")
	}
	if form, _ := op.lastTokenForm.Load().(string); !strings.Contains(form, "code_verifier="+verifier) {
		t.Fatalf("code_verifier not sent: %s", form)
	}
	want := externalidp.ExternalIdentity{
		ProviderType: "oidc", ProviderID: "corp", ExternalID: wantExternalID(op.issuer(), testSubject),
		Username: "alice", DisplayName: "Alice Example", Email: "alice@example.com",
	}
	if id.ProviderType != want.ProviderType || id.ProviderID != want.ProviderID || id.ExternalID != want.ExternalID ||
		id.Username != want.Username || id.DisplayName != want.DisplayName || id.Email != want.Email {
		t.Fatalf("identity = %+v, want %+v", id, want)
	}
	if id.Raw["department"] != "eng" || id.Raw["locale_hint"] != "en" || id.Raw["sub"] != testSubject {
		t.Fatalf("Raw lacks id-token or userinfo claims: %v", id.Raw)
	}
	for _, k := range []string{"nonce", "at_hash", "c_hash"} {
		if _, ok := id.Raw[k]; ok {
			t.Fatalf("Raw carries %s", k)
		}
	}
	raw, _ := json.Marshal(id.Raw)
	assertClean(t, op, "Raw", string(raw))
	if strings.Contains(string(raw), verifier) || strings.Contains(string(raw), nonce) {
		t.Fatal("Raw carries the verifier or nonce")
	}
}

func TestIssuerValidation(t *testing.T) {
	cases := map[string]string{
		"http scheme": "http://op.example.com",
		"no scheme":   "op.example.com",
		"query":       "https://op.example.com/?tenant=1",
		"empty query": "https://op.example.com/?",
		"fragment":    "https://op.example.com/#x",
		"userinfo":    "https://user:pw@op.example.com",
		"empty":       "",
		"unparseable": "https://op.example.com/%zz",
		"ftp":         "ftp://op.example.com",
		"no host":     "https:///path",
		"overlong":    "https://op.example.com/" + strings.Repeat("a", maxIssuerLen),
	}
	for name, iss := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := build(idpRow(t, map[string]any{"issuer": iss, "client_id": "c", "client_secret": "s"}), nil, nil)
			if !errors.Is(err, externalidp.ErrInvalidConfig) {
				t.Fatalf("issuer %q: err = %v, want ErrInvalidConfig", iss, err)
			}
		})
	}
	other := map[string]map[string]any{
		"missing client_id":     {"issuer": "https://op.example.com", "client_secret": "s"},
		"missing client_secret": {"issuer": "https://op.example.com", "client_id": "c"},
		"bad scope":             {"issuer": "https://op.example.com", "client_id": "c", "client_secret": "s", "scopes": []string{"a b"}},
		"bad username_claim":    {"issuer": "https://op.example.com", "client_id": "c", "client_secret": "s", "username_claim": "a b"},
		"wrong type":            {"issuer": "https://op.example.com", "client_id": "c", "client_secret": "s", "scopes": "openid"},
	}
	for name, cfg := range other {
		t.Run(name, func(t *testing.T) {
			if _, err := build(idpRow(t, cfg), nil, nil); !errors.Is(err, externalidp.ErrInvalidConfig) {
				t.Fatalf("err = %v, want ErrInvalidConfig", err)
			}
		})
	}
	p, err := build(idpRow(t, map[string]any{"issuer": "https://op.example.com/realms/x", "client_id": "c", "client_secret": "s", "scopes": []string{"email", "groups"}}), nil, nil)
	if err != nil {
		t.Fatalf("valid config refused: %v", err)
	}
	if strings.Join(p.cfg.Scopes, " ") != "openid email groups" {
		t.Fatalf("scopes = %v, openid must be added", p.cfg.Scopes)
	}
}

// The registered factory uses the SSRF-guarded client: an issuer on loopback
// (as every test OP is) must never be contacted.
func TestProductionClientRefusesLoopbackIssuer(t *testing.T) {
	op := newFakeOP(t)
	prov, err := newProvider(idpRow(t, op.config(nil)))
	if err != nil {
		t.Fatalf("newProvider: %v", err)
	}
	_, err = prov.Authorize(context.Background(), &externalidp.AuthorizeRequest{State: "s", RedirectURI: testRedirect})
	if !errors.Is(err, externalidp.ErrAuthFailed) {
		t.Fatalf("err = %v, want ErrAuthFailed", err)
	}
	if n := op.discoveryCalls.Load(); n != 0 {
		t.Fatalf("production client reached the loopback OP %d times", n)
	}
	// And the registry hands out that same factory.
	reg := externalidp.DefaultRegistry
	if !reg.Has(externalidp.TypeOIDC) || reg.RequiresLicense(externalidp.TypeOIDC) {
		t.Fatal("oidc must be registered as a free type")
	}
	viaReg, err := reg.Build(idpRow(t, op.config(nil)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := viaReg.Authorize(context.Background(), &externalidp.AuthorizeRequest{State: "s", RedirectURI: testRedirect}); err == nil || op.discoveryCalls.Load() != 0 {
		t.Fatal("registry-built provider reached the loopback OP")
	}
}

func TestDiscoveryIssuerMismatch(t *testing.T) {
	cases := map[string]func(op *fakeOP) string{
		"other host":     func(*fakeOP) string { return "https://evil.example.com" },
		"trailing slash": func(op *fakeOP) string { return op.issuer() + "/" },
		"case":           func(op *fakeOP) string { return strings.ToUpper(op.issuer()) },
	}
	for name, iss := range cases {
		t.Run(name, func(t *testing.T) {
			op := newFakeOP(t)
			op.discoveryIssuer = iss(op)
			_, err := op.login(t, op.provider(t, nil))
			if !errors.Is(err, externalidp.ErrAuthFailed) || !strings.Contains(err.Error(), "issuer mismatch") {
				t.Fatalf("err = %v, want discovery issuer mismatch", err)
			}
		})
	}
}

func TestIDTokenRejected(t *testing.T) {
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	otherEC, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		setup  func(op *fakeOP)
		reason string
	}{
		{"alg none", func(op *fakeOP) { op.sign = unsignedToken }, "alg"},
		{"HS256 with the client secret", func(op *fakeOP) {
			op.sign = func(c map[string]any) string { return op.signWith(jose.HS256, []byte(testClientSecret), op.kid, c) }
		}, "alg"},
		{"HS256 without kid", func(op *fakeOP) {
			op.sign = func(c map[string]any) string { return op.signWith(jose.HS256, []byte(testClientSecret), "", c) }
		}, "alg"},
		{"RS512 (not on the allow-list)", func(op *fakeOP) {
			op.sign = func(c map[string]any) string { return op.signWith(jose.RS512, op.rsaKey, op.kid, c) }
		}, "alg"},
		{"key not in JWKS, same kid", func(op *fakeOP) {
			op.sign = func(c map[string]any) string { return op.signWith(jose.RS256, otherKey, op.kid, c) }
		}, "signature"},
		{"key not in JWKS, unknown kid", func(op *fakeOP) {
			op.sign = func(c map[string]any) string { return op.signWith(jose.RS256, otherKey, "nope", c) }
		}, "signature"},
		{"EC key not in JWKS", func(op *fakeOP) {
			op.sign = func(c map[string]any) string { return op.signWith(jose.ES256, otherEC, "ec1", c) }
		}, "signature"},
		{"wrong iss", func(op *fakeOP) { op.mutateClaims = func(c map[string]any) { c["iss"] = "https://evil.example.com" } }, "iss"},
		{"wrong aud", func(op *fakeOP) { op.mutateClaims = func(c map[string]any) { c["aud"] = []string{"someone-else"} } }, "aud"},
		{"multi aud without azp", func(op *fakeOP) {
			op.mutateClaims = func(c map[string]any) { c["aud"] = []string{testClientID, "other"} }
		}, "azp"},
		{"azp for another client", func(op *fakeOP) { op.mutateClaims = func(c map[string]any) { c["azp"] = "other" } }, "azp"},
		{"expired", func(op *fakeOP) {
			op.mutateClaims = func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() }
		}, "exp"},
		{"iat in future", func(op *fakeOP) {
			op.mutateClaims = func(c map[string]any) { c["iat"] = time.Now().Add(time.Hour).Unix() }
		}, "iat"},
		{"wrong nonce", func(op *fakeOP) { op.mutateClaims = func(c map[string]any) { c["nonce"] = "attacker-nonce" } }, "nonce"},
		{"missing nonce", func(op *fakeOP) { op.mutateClaims = func(c map[string]any) { delete(c, "nonce") } }, "nonce"},
		{"missing sub", func(op *fakeOP) { op.mutateClaims = func(c map[string]any) { delete(c, "sub") } }, "sub"},
		{"jku header pointing elsewhere", func(op *fakeOP) {
			op.sign = func(c map[string]any) string {
				opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "attacker").WithHeader("jku", "https://evil.example.com/jwks")
				s, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: otherKey}, opts)
				b, _ := json.Marshal(c)
				jws, _ := s.Sign(b)
				out, _ := jws.CompactSerialize()
				return out
			}
		}, "signature"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			op := newFakeOP(t)
			tc.setup(op)
			_, err := op.login(t, op.provider(t, nil))
			if !errors.Is(err, externalidp.ErrAuthFailed) {
				t.Fatalf("err = %v, want ErrAuthFailed", err)
			}
			if !strings.Contains(err.Error(), "("+tc.reason+")") {
				t.Fatalf("err = %v, want reason %q", err, tc.reason)
			}
			assertClean(t, op, "error", err.Error())
		})
	}
}

func TestES256Accepted(t *testing.T) {
	op := newFakeOP(t)
	op.sign = func(c map[string]any) string { return op.signWith(jose.ES256, op.ecKey, "ec1", c) }
	if _, err := op.login(t, op.provider(t, nil)); err != nil {
		t.Fatalf("ES256 token refused: %v", err)
	}
}

func TestPKCEVerifierChecked(t *testing.T) {
	op := newFakeOP(t)
	p := op.provider(t, nil)
	ctx := context.Background()
	auth, err := p.Authorize(ctx, &externalidp.AuthorizeRequest{State: "s", RedirectURI: testRedirect})
	if err != nil {
		t.Fatal(err)
	}
	code := op.grant(auth.URL)
	cs := map[string]string{stateNonce: auth.ConnectorState[stateNonce], statePKCE: "a-different-verifier-aaaaaaaaaaaaaaaaaaaaaaaaaa"}
	_, err = p.Exchange(ctx, &externalidp.CallbackRequest{Code: code, RedirectURI: testRedirect, ConnectorState: cs})
	if !errors.Is(err, externalidp.ErrAuthFailed) || !strings.Contains(err.Error(), "invalid_grant") {
		t.Fatalf("err = %v, want token endpoint invalid_grant", err)
	}
	if op.lastVerifierOK.Load() {
		t.Fatal("fake OP accepted a wrong verifier")
	}
	assertClean(t, op, "error", err.Error())
}

func TestMissingConnectorStateFailsBeforeAnyCall(t *testing.T) {
	op := newFakeOP(t)
	p := op.provider(t, nil)
	for name, cs := range map[string]map[string]string{
		"none":        nil,
		"no nonce":    {statePKCE: "v"},
		"no verifier": {stateNonce: "n"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := p.Exchange(context.Background(), &externalidp.CallbackRequest{Code: "c", RedirectURI: testRedirect, ConnectorState: cs})
			if !errors.Is(err, externalidp.ErrAuthFailed) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	if op.tokenCalls.Load() != 0 {
		t.Fatal("token endpoint called without login state")
	}
}

func TestUserinfo(t *testing.T) {
	t.Run("sub mismatch fails", func(t *testing.T) {
		op := newFakeOP(t)
		op.userinfoSub = "someone-else"
		_, err := op.login(t, op.provider(t, nil))
		if !errors.Is(err, externalidp.ErrAuthFailed) || !strings.Contains(err.Error(), "userinfo sub mismatch") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("not discovered is skipped", func(t *testing.T) {
		op := newFakeOP(t)
		op.noUserinfo = true
		op.userinfoSub = "would-mismatch"
		id, err := op.login(t, op.provider(t, nil))
		if err != nil {
			t.Fatalf("login: %v", err)
		}
		if _, ok := id.Raw["locale_hint"]; ok {
			t.Fatal("userinfo was called although not discovered")
		}
	})
	t.Run("malformed fails closed", func(t *testing.T) {
		op := newFakeOP(t)
		op.userinfoBody = []byte("eyJhbGciOiJSUzI1NiJ9.e30.sig")
		if _, err := op.login(t, op.provider(t, nil)); !errors.Is(err, externalidp.ErrAuthFailed) {
			t.Fatalf("err = %v", err)
		}
	})
}

// Discovery and userinfo must refuse an oversized body as such: a cap that
// truncated instead would surface as "malformed", and no cap would accept it.
// JWKS is also capped by zitadel, so only failure is asserted there. The token
// response is truncated by oauth2's own 1 MiB LimitReader before our cap could
// trigger, so it has no case here.
func TestOversizedBodies(t *testing.T) {
	cases := []struct {
		name  string
		setup func(op *fakeOP)
		want  string
	}{
		{"discovery", func(op *fakeOP) {
			op.discoveryBody = padded(map[string]any{
				"issuer": op.issuer(), "authorization_endpoint": op.issuer() + "/authorize",
				"token_endpoint": op.issuer() + "/token", "jwks_uri": op.issuer() + "/jwks",
			})
		}, "discovery response too large"},
		{"jwks", func(op *fakeOP) {
			b, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &op.rsaKey.PublicKey, KeyID: op.kid, Algorithm: "RS256", Use: "sig"}}})
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			op.jwksBody = padded(m)
		}, "id_token rejected"},
		{"userinfo", func(op *fakeOP) { op.userinfoBody = padded(map[string]any{"sub": testSubject}) }, "userinfo response too large"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			op := newFakeOP(t)
			tc.setup(op)
			_, err := op.login(t, op.provider(t, nil))
			if !errors.Is(err, externalidp.ErrAuthFailed) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("oversized %s: err = %v, want %q", tc.name, err, tc.want)
			}
		})
	}
}

func TestCappedClientRefusesNilTransport(t *testing.T) {
	if _, err := cappedClient(&http.Client{}); !errors.Is(err, errNoTransport) {
		t.Fatalf("nil transport: err = %v, want errNoTransport", err)
	}
	if _, err := cappedClient(nil); !errors.Is(err, errNoTransport) {
		t.Fatalf("nil client: err = %v, want errNoTransport", err)
	}
	hc, err := productionClient()
	if err != nil {
		t.Fatalf("production client: %v", err)
	}
	if _, ok := hc.Transport.(*capTransport); !ok {
		t.Fatalf("production transport is %T, want *capTransport", hc.Transport)
	}
}

func TestDiscoveryEndpointsMustBeHTTPS(t *testing.T) {
	for _, field := range []string{"authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint"} {
		t.Run(field, func(t *testing.T) {
			op := newFakeOP(t)
			doc := map[string]any{
				"issuer":                 op.issuer(),
				"authorization_endpoint": op.issuer() + "/authorize",
				"token_endpoint":         op.issuer() + "/token",
				"jwks_uri":               op.issuer() + "/jwks",
				"userinfo_endpoint":      op.issuer() + "/userinfo",
			}
			doc[field] = "http://op.example.com/" + field
			op.discoveryBody, _ = json.Marshal(doc)
			_, err := op.login(t, op.provider(t, nil))
			if !errors.Is(err, externalidp.ErrAuthFailed) || !strings.Contains(err.Error(), "discovery "+field) {
				t.Fatalf("http %s: err = %v", field, err)
			}
			if op.tokenCalls.Load() != 0 {
				t.Fatal("token endpoint called despite a rejected discovery document")
			}
		})
	}
}

func wantExternalID(issuer, sub string) string {
	sum := sha256.Sum256([]byte(issuer))
	return hex.EncodeToString(sum[:])[:issuerTagLen] + ":" + sub
}

func TestExternalIDBoundToIssuer(t *testing.T) {
	a, err := externalIDFor("https://op-a.example.com", "same-sub")
	if err != nil {
		t.Fatal(err)
	}
	b, err := externalIDFor("https://op-b.example.com", "same-sub")
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("same sub at two issuers maps to one ExternalID")
	}
	again, _ := externalIDFor("https://op-a.example.com", "same-sub")
	if again != a || !strings.HasSuffix(a, ":same-sub") || len(a) != issuerTagLen+1+len("same-sub") {
		t.Fatalf("ExternalID not stable or not tag:sub: %q / %q", a, again)
	}

	// Same row, issuer re-pointed to another OP: the binding key changes.
	opA, opB := newFakeOP(t), newFakeOP(t)
	idA, err := opA.login(t, opA.provider(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	idB, err := opB.login(t, opB.provider(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if idA.ExternalID == idB.ExternalID || idA.ProviderID != idB.ProviderID {
		t.Fatalf("same code + same sub at two issuers gave one ExternalID %q", idA.ExternalID)
	}
	idA2, _ := opA.login(t, opA.provider(t, nil))
	if idA2.ExternalID != idA.ExternalID {
		t.Fatal("ExternalID changed between logins at the same issuer")
	}
}

func TestOverlongSubRefused(t *testing.T) {
	ok := strings.Repeat("s", maxSubLen)
	id, err := externalIDFor("https://op.example.com", ok)
	if err != nil || len(id) != maxExternalIDLen {
		t.Fatalf("max-length sub: len %d err %v", len(id), err)
	}
	op := newFakeOP(t)
	op.noUserinfo = true
	op.mutateClaims = func(c map[string]any) { c["sub"] = strings.Repeat("s", maxSubLen+1) }
	_, err = op.login(t, op.provider(t, nil))
	if !errors.Is(err, externalidp.ErrAuthFailed) || !strings.Contains(err.Error(), "sub empty or longer") {
		t.Fatalf("overlong sub: err = %v", err)
	}
}

func TestVerifyReasonOmitsLibraryText(t *testing.T) {
	const expected = "expected-nonce-SECRET-abc"
	libErr := fmt.Errorf("%w: expected %q but was %q", zoidc.ErrNonceInvalid, expected, "other")
	if got := verifyReason(libErr); got != "nonce" {
		t.Fatalf("verifyReason = %q", got)
	}
	if got := verifyReason(errors.New("something " + expected)); got != "invalid" {
		t.Fatalf("unknown error reason = %q", got)
	}
	// End to end: the nonce mismatch error must not quote the stored nonce.
	op := newFakeOP(t)
	op.mutateClaims = func(c map[string]any) { c["nonce"] = "attacker-nonce" }
	_, err := op.login(t, op.provider(t, nil))
	if err == nil || strings.Contains(err.Error(), "attacker-nonce") || strings.Contains(err.Error(), "expected") {
		t.Fatalf("error carries library text: %v", err)
	}
	assertClean(t, op, "error", err.Error())
}

func TestIssuedAtClockSkew(t *testing.T) {
	cases := []struct {
		ahead time.Duration
		ok    bool
	}{{30 * time.Second, true}, {5 * time.Minute, false}}
	for _, tc := range cases {
		t.Run(tc.ahead.String(), func(t *testing.T) {
			op := newFakeOP(t)
			op.mutateClaims = func(c map[string]any) { c["iat"] = time.Now().Add(tc.ahead).Unix() }
			_, err := op.login(t, op.provider(t, nil))
			if tc.ok && err != nil {
				t.Fatalf("iat %v ahead refused: %v", tc.ahead, err)
			}
			if !tc.ok && (err == nil || !strings.Contains(err.Error(), "(iat)")) {
				t.Fatalf("iat %v ahead: err = %v, want iat rejection", tc.ahead, err)
			}
		})
	}
}

func TestTokenEndpointFailures(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"400 invalid_grant", 400, `{"error":"invalid_grant","error_description":"leak ` + testClientSecret + `"}`, "invalid_grant"},
		{"401 non-json", 401, `<html>` + testClientSecret + `</html>`, "token exchange failed"},
		{"500", 500, `oops ` + testAccessToken, "token exchange failed"},
		{"200 garbage", 0, `not json ` + testAccessToken, "token exchange failed"},
		{"200 no id_token", 0, `{"access_token":"` + testAccessToken + `","token_type":"Bearer"}`, "no id_token"},
		{"200 empty", 0, `{}`, "token exchange failed"},
		{"weird error code", 400, `{"error":"Bad Code; drop table"}`, "token exchange failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			op := newFakeOP(t)
			op.tokenStatus = tc.status
			op.tokenBody = []byte(tc.body)
			_, err := op.login(t, op.provider(t, nil))
			if !errors.Is(err, externalidp.ErrAuthFailed) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want ErrAuthFailed containing %q", err, tc.want)
			}
			assertClean(t, op, "error", err.Error())
			if strings.Contains(err.Error(), "html") || strings.Contains(err.Error(), "drop table") {
				t.Fatalf("upstream body in error: %v", err)
			}
		})
	}
}

func TestEmailVerification(t *testing.T) {
	cases := []struct {
		name      string
		verified  any // nil = claim absent
		uiEmail   bool
		trust     bool
		wantEmail string
	}{
		{"verified", true, false, false, "alice@example.com"},
		{"unverified dropped", false, false, false, ""},
		{"verified claim absent dropped", nil, false, false, ""},
		{"string true accepted", "true", false, false, "alice@example.com"},
		{"unverified kept when trusted", false, false, true, "alice@example.com"},
		{"userinfo unverified dropped", nil, true, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			op := newFakeOP(t)
			op.mutateClaims = func(c map[string]any) {
				if tc.verified == nil {
					delete(c, "email_verified")
				} else {
					c["email_verified"] = tc.verified
				}
				if tc.uiEmail {
					delete(c, "email")
				}
			}
			if tc.uiEmail {
				op.userinfoClaims = map[string]any{"email": "alice@example.com", "email_verified": false}
			}
			id, err := op.login(t, op.provider(t, map[string]any{"trust_unverified_email": tc.trust}))
			if err != nil {
				t.Fatalf("login: %v", err)
			}
			if id.Email != tc.wantEmail {
				t.Fatalf("Email = %q, want %q", id.Email, tc.wantEmail)
			}
		})
	}
}

// Email and email_verified are one pair from one source; a verified flag from
// one source never vouches for an address from the other.
func TestEmailPairFromOneSource(t *testing.T) {
	cases := []struct {
		name      string
		idToken   map[string]any // replaces the email claims in the ID token
		userinfo  map[string]any
		wantEmail string
	}{
		{"id token verified without email, userinfo email unverified",
			map[string]any{"email_verified": true},
			map[string]any{"email": "mallory@example.com", "email_verified": false}, ""},
		{"id token email unverified, userinfo same address verified",
			map[string]any{"email": "mallory@example.com", "email_verified": false},
			map[string]any{"email": "mallory@example.com", "email_verified": true}, ""},
		{"id token has nothing, userinfo email verified",
			map[string]any{},
			map[string]any{"email": "bob@example.com", "email_verified": true}, "bob@example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			op := newFakeOP(t)
			op.mutateClaims = func(c map[string]any) {
				delete(c, "email")
				delete(c, "email_verified")
				for k, v := range tc.idToken {
					c[k] = v
				}
			}
			op.userinfoClaims = tc.userinfo
			id, err := op.login(t, op.provider(t, nil))
			if err != nil {
				t.Fatalf("login: %v", err)
			}
			if id.Email != tc.wantEmail {
				t.Fatalf("Email = %q, want %q", id.Email, tc.wantEmail)
			}
		})
	}
}

func TestUsernameMapping(t *testing.T) {
	cases := []struct {
		name   string
		claim  string
		mutate func(map[string]any)
		want   string
	}{
		{"default preferred_username", "", nil, "alice"},
		{"custom claim", "upn", func(c map[string]any) { c["upn"] = "alice@corp.example.com" }, "alice@corp.example.com"},
		{"custom claim absent falls back", "upn", nil, "alice"},
		{"nothing falls back to sub", "", func(c map[string]any) { delete(c, "preferred_username") }, testSubject},
		{"never email", "", func(c map[string]any) { delete(c, "preferred_username") }, testSubject},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			op := newFakeOP(t)
			op.noUserinfo = true
			op.mutateClaims = tc.mutate
			extra := map[string]any{}
			if tc.claim != "" {
				extra["username_claim"] = tc.claim
			}
			id, err := op.login(t, op.provider(t, extra))
			if err != nil {
				t.Fatalf("login: %v", err)
			}
			if id.Username != tc.want || id.ExternalID != wantExternalID(op.issuer(), testSubject) {
				t.Fatalf("Username = %q ExternalID = %q", id.Username, id.ExternalID)
			}
		})
	}
}

func TestRawBounded(t *testing.T) {
	op := newFakeOP(t)
	op.noUserinfo = true
	op.mutateClaims = func(c map[string]any) {
		c["huge"] = strings.Repeat("y", maxRawValueBytes+1)
		for i := 0; i < 200; i++ {
			c[fmt.Sprintf("k%03d", i)] = i
		}
	}
	id, err := op.login(t, op.provider(t, nil))
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if len(id.Raw) > maxRawKeys {
		t.Fatalf("Raw has %d keys", len(id.Raw))
	}
	if _, ok := id.Raw["huge"]; ok {
		t.Fatal("oversized claim kept in Raw")
	}
}

func TestDiscoveryCache(t *testing.T) {
	op := newFakeOP(t)
	cache := newDiscoveryCache(discoveryTTL, discoveryCacheMax)
	now := time.Unix(1_700_000_000, 0)
	cache.now = func() time.Time { return now }
	mk := func(extra map[string]any) *provider {
		p, err := build(idpRow(t, op.config(extra)), op.client(), cache)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	authorize := func(p *provider) {
		t.Helper()
		if _, err := p.Authorize(context.Background(), &externalidp.AuthorizeRequest{State: "s", RedirectURI: testRedirect}); err != nil {
			t.Fatal(err)
		}
	}

	// Rebuilt per request from the same row: discovery runs once.
	authorize(mk(nil))
	authorize(mk(nil))
	if _, err := op.login(t, mk(nil)); err != nil {
		t.Fatal(err)
	}
	if n := op.discoveryCalls.Load(); n != 1 {
		t.Fatalf("discovery calls = %d, want 1 (cached)", n)
	}
	// An edited row gets a new key.
	authorize(mk(map[string]any{"scopes": []string{"email"}}))
	if n := op.discoveryCalls.Load(); n != 2 {
		t.Fatalf("discovery calls after config change = %d, want 2", n)
	}
	// TTL expiry refetches.
	now = now.Add(discoveryTTL + time.Second)
	authorize(mk(nil))
	if n := op.discoveryCalls.Load(); n != 3 {
		t.Fatalf("discovery calls after ttl = %d, want 3", n)
	}
	// A failed discovery is negative-cached for discoveryFailureTTL: no
	// outbound call in that window, the same fixed reason, then a retry.
	op2 := newFakeOP(t)
	op2.discoveryIssuer = "https://evil.example.com"
	p2, _ := build(idpRow(t, op2.config(nil)), op2.client(), cache)
	try := func() error {
		_, err := p2.Authorize(context.Background(), &externalidp.AuthorizeRequest{State: "s", RedirectURI: testRedirect})
		return err
	}
	if err := try(); err == nil || !strings.Contains(err.Error(), "issuer mismatch") {
		t.Fatalf("first failure: %v", err)
	}
	now = now.Add(discoveryFailureTTL - time.Second)
	err := try()
	if err == nil || !strings.Contains(err.Error(), "discovery failed recently") || !errors.Is(err, externalidp.ErrAuthFailed) {
		t.Fatalf("within negative ttl: %v", err)
	}
	if n := op2.discoveryCalls.Load(); n != 1 {
		t.Fatalf("discovery calls within negative ttl = %d, want 1", n)
	}
	now = now.Add(2 * time.Second)
	if err := try(); err == nil {
		t.Fatal("mismatched issuer accepted on retry")
	}
	if n := op2.discoveryCalls.Load(); n != 2 {
		t.Fatalf("discovery calls after negative ttl = %d, want 2", n)
	}
	// The successful row's entry is untouched by the other row's failure.
	before := op.discoveryCalls.Load()
	authorize(mk(nil))
	if op.discoveryCalls.Load() != before {
		t.Fatal("a failure on one row evicted or replaced another row's success")
	}
}

func TestDiscoveryCacheBoundedAndConcurrent(t *testing.T) {
	c := newDiscoveryCache(time.Minute, 4)
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				k := strconv.Itoa(g*1000 + i)
				c.put(k, &discovered{})
				c.get(k)
			}
		}(g)
	}
	wg.Wait()
	if n := c.len(); n > 4 {
		t.Fatalf("cache grew to %d entries, max 4", n)
	}

	op := newFakeOP(t)
	shared := newDiscoveryCache(discoveryTTL, discoveryCacheMax)
	p, err := build(idpRow(t, op.config(nil)), op.client(), shared)
	if err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := op.login(t, p)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent login: %v", err)
		}
	}
}

// ---- through the framework: state entry, Redis, single use ----

type oneRowRepo struct{ idp *externalidp.ExternalIDP }

func (r oneRowRepo) Create(context.Context, *externalidp.ExternalIDP) error { return nil }
func (r oneRowRepo) GetByID(_ context.Context, id int64) (*externalidp.ExternalIDP, error) {
	if id != r.idp.ID {
		return nil, gorm.ErrRecordNotFound
	}
	cp := *r.idp
	return &cp, nil
}
func (r oneRowRepo) GetByCode(_ context.Context, _ int64, code string) (*externalidp.ExternalIDP, error) {
	if code != r.idp.Code {
		return nil, gorm.ErrRecordNotFound
	}
	cp := *r.idp
	return &cp, nil
}
func (r oneRowRepo) Update(context.Context, *externalidp.ExternalIDP) error { return nil }
func (r oneRowRepo) Delete(context.Context, int64) error                    { return nil }
func (r oneRowRepo) List(context.Context, int64, bool) ([]*externalidp.ExternalIDP, error) {
	return []*externalidp.ExternalIDP{r.idp}, nil
}

func TestThroughService_StateRoundTripAndReplay(t *testing.T) {
	op := newFakeOP(t)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	reg := externalidp.NewRegistry()
	cache := newDiscoveryCache(discoveryTTL, discoveryCacheMax)
	reg.Register(externalidp.TypeOIDC, func(idp *externalidp.ExternalIDP) (externalidp.Provider, error) {
		return build(idp, op.client(), cache)
	})
	// Plaintext secret in the row: decryptConfig passes values without the
	// enc: prefix through, so no master key is needed here.
	svc := externalidp.NewService(oneRowRepo{idp: idpRow(t, op.config(nil))}, nil, rdb, reg, nil, nil)
	ctx := context.Background()

	started, err := svc.StartLogin(ctx, 42, "corp", testRedirect, "/apps")
	if err != nil {
		t.Fatalf("StartLogin: %v", err)
	}
	authURL := started.AuthorizeURL
	q := mustQuery(t, authURL)
	keys := mr.Keys()
	if len(keys) != 1 || !strings.HasSuffix(keys[0], q.Get("state")) {
		t.Fatalf("redis keys = %v", keys)
	}
	stored, _ := mr.Get(keys[0])
	if !strings.Contains(stored, q.Get("nonce")) || !strings.Contains(stored, `"pkce_verifier"`) {
		t.Fatalf("nonce/verifier not in the state entry: %s", stored)
	}
	if strings.Contains(stored, testClientSecret) {
		t.Fatal("client secret written to Redis")
	}

	code := op.grant(authURL)
	_, id, _, _, err := svc.FinishLogin(ctx, q.Get("state"), code, started.BrowserSecret)
	if err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}
	if id.ExternalID != wantExternalID(op.issuer(), testSubject) || id.ProviderType != "oidc" {
		t.Fatalf("identity = %+v", id)
	}
	tokenCalls := op.tokenCalls.Load()
	if _, _, _, _, err := svc.FinishLogin(ctx, q.Get("state"), code, started.BrowserSecret); !errors.Is(err, externalidp.ErrStateMismatch) {
		t.Fatalf("replay: err = %v, want ErrStateMismatch", err)
	}
	if op.tokenCalls.Load() != tokenCalls {
		t.Fatal("a replayed state reached the token endpoint")
	}
}
