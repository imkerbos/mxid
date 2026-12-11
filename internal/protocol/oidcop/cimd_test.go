package oidcop

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"

	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/imkerbos/mxid/internal/protocol/resolver"
	"github.com/imkerbos/mxid/pkg/safehttp"
)

const cimdClient = "https://client.example.com/oauth/client-metadata"

// fakeDocs serves metadata documents to the resolver in place of the network.
type fakeDocs struct {
	mu     sync.Mutex
	docs   map[string]string
	err    error
	maxAge time.Duration
	calls  int
}

func (f *fakeDocs) fetch(_ context.Context, u string) ([]byte, time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, 0, f.err
	}
	body, ok := f.docs[u]
	if !ok {
		return nil, 0, rejectMetadata("HTTP 404")
	}
	return []byte(body), f.maxAge, nil
}

func (f *fakeDocs) set(u, body string) {
	f.mu.Lock()
	f.docs[u] = body
	f.mu.Unlock()
}

func (f *fakeDocs) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func doc(fields map[string]any) string {
	m := map[string]any{
		"client_id":                  cimdClient,
		"client_name":                "Example CLI",
		"redirect_uris":              []string{"http://localhost/callback", "http://127.0.0.1/callback"},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	}
	for k, v := range fields {
		if v == nil {
			delete(m, k)
			continue
		}
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func TestValidateClientIDURL(t *testing.T) {
	long := "https://example.com/" + strings.Repeat("a", maxClientIDURLLen)
	for _, tc := range []struct {
		url string
		ok  bool
	}{
		{cimdClient, true},
		{"https://example.com:8443/client", true},
		{"https://example.com/a/b.json", true},
		{"http://example.com/client", false},
		{"HTTPS://example.com/client", false},
		{"https://example.com", false},
		{"https://example.com/", false},
		{"https://example.com/client?x=1", false},
		{"https://example.com/client#f", false},
		{"https://user@example.com/client", false},
		{"https://example.com/a/../client", false},
		{"https://example.com/./client", false},
		{"https://example.com/a/%2e%2e/client", false},
		{"https:///client", false},
		{long, false},
	} {
		err := validateClientIDURL(tc.url)
		if (err == nil) != tc.ok {
			t.Errorf("%q: err = %v, want ok=%v", tc.url, err, tc.ok)
		}
	}
}

func TestParseClientMetadata(t *testing.T) {
	pub := func() any {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}}
	}
	priv := func() any {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: k, KeyID: "k1", Algorithm: "ES256"}}}
	}
	many := make([]string, cimdMaxRedirectURIs+1)
	for i := range many {
		many[i] = fmt.Sprintf("https://app.example.com/cb%d", i)
	}
	for _, tc := range []struct {
		name   string
		body   string
		want   string // "" = valid
		method string
	}{
		{"minimal valid", doc(nil), "", "none"},
		{"no auth method means none", doc(map[string]any{"token_endpoint_auth_method": nil}), "", "none"},
		{"default grant is code", doc(map[string]any{"grant_types": nil}), "", "none"},
		{"https redirect", doc(map[string]any{"redirect_uris": []string{"https://app.example.com/cb"}}), "", "none"},
		{"ipv6 loopback", doc(map[string]any{"redirect_uris": []string{"http://[::1]/cb"}}), "", "none"},
		{"private_key_jwt with jwks", doc(map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks": pub()}), "", "private_key_jwt"},
		{"picks first supported from list", doc(map[string]any{"token_endpoint_auth_method": nil, "token_endpoint_auth_methods_supported": []string{"tls_client_auth", "private_key_jwt", "none"}, "jwks": pub()}), "", "private_key_jwt"},

		{"not json", "nope", "not a JSON object", ""},
		{"client_id mismatch", doc(map[string]any{"client_id": "https://evil.example.com/oauth/client-metadata"}), "client_id does not match", ""},
		{"client_id normalised", doc(map[string]any{"client_id": "https://client.example.com:443/oauth/client-metadata"}), "client_id does not match", ""},
		{"client_secret", doc(map[string]any{"client_secret": "s"}), "client_secret is not allowed", ""},
		{"client_secret_expires_at", doc(map[string]any{"client_secret_expires_at": 0}), "client_secret_expires_at is not allowed", ""},
		{"shared secret method", doc(map[string]any{"token_endpoint_auth_method": "client_secret_basic"}), "shared-secret", ""},
		{"shared secret in list", doc(map[string]any{"token_endpoint_auth_method": nil, "token_endpoint_auth_methods_supported": []string{"none", "client_secret_post"}}), "shared-secret", ""},
		{"method not in list", doc(map[string]any{"token_endpoint_auth_methods_supported": []string{"private_key_jwt"}}), "not in token_endpoint_auth_methods_supported", ""},
		{"unsupported method", doc(map[string]any{"token_endpoint_auth_method": "tls_client_auth"}), "unsupported", ""},
		{"nothing supported in list", doc(map[string]any{"token_endpoint_auth_method": nil, "token_endpoint_auth_methods_supported": []string{"tls_client_auth"}}), "no supported", ""},
		{"private_key_jwt without keys", doc(map[string]any{"token_endpoint_auth_method": "private_key_jwt"}), "needs an inline jwks", ""},
		{"private_key_jwt with jwks_uri", doc(map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "https://client.example.com/jwks"}), "needs an inline jwks", ""},
		{"jwks and jwks_uri", doc(map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks": pub(), "jwks_uri": "https://client.example.com/jwks"}), "must not both", ""},
		{"private key material", doc(map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks": priv()}), "public keys only", ""},
		{"no redirect_uris", doc(map[string]any{"redirect_uris": nil}), "redirect_uris", ""},
		{"too many redirect_uris", doc(map[string]any{"redirect_uris": many}), "redirect_uris", ""},
		{"http redirect off loopback", doc(map[string]any{"redirect_uris": []string{"http://app.example.com/cb"}}), "loopback", ""},
		{"custom scheme", doc(map[string]any{"redirect_uris": []string{"com.example.app:/cb"}}), "invalid redirect_uri", ""},
		{"redirect fragment", doc(map[string]any{"redirect_uris": []string{"https://app.example.com/cb#x"}}), "invalid redirect_uri", ""},
		{"javascript redirect", doc(map[string]any{"redirect_uris": []string{"javascript://app.example.com/%0aalert(1)"}}), "loopback", ""},
		{"refresh only", doc(map[string]any{"grant_types": []string{"refresh_token"}}), "authorization_code", ""},
		{"implicit only", doc(map[string]any{"grant_types": []string{"implicit"}}), "authorization_code", ""},
		{"no code response type", doc(map[string]any{"response_types": []string{"token"}}), "response_types", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			md, err := parseClientMetadata(cimdClient, []byte(tc.body))
			if tc.want == "" {
				if err != nil {
					t.Fatalf("rejected a valid document: %v", err)
				}
				if md.AuthMethod != tc.method {
					t.Fatalf("auth method = %q, want %q", md.AuthMethod, tc.method)
				}
				if tc.method == "private_key_jwt" && (md.JWKS == nil || len(md.JWKS.Keys) != 1) {
					t.Fatalf("keys not carried: %+v", md.JWKS)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want one mentioning %q", err, tc.want)
			}
			if isTransient(err) {
				t.Fatal("an invalid document must not count as a transient failure")
			}
		})
	}
}

func TestParseClientMetadata_GrantFiltering(t *testing.T) {
	md, err := parseClientMetadata(cimdClient, []byte(doc(map[string]any{"grant_types": []string{"authorization_code", "client_credentials", "refresh_token", "authorization_code"}})))
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(md.GrantTypes) != "[authorization_code refresh_token]" {
		t.Fatalf("grant types = %v: only the code flow and refresh, once each", md.GrantTypes)
	}
	long := strings.Repeat("名", cimdMaxNameLen+10)
	md, err = parseClientMetadata(cimdClient, []byte(doc(map[string]any{"client_name": long})))
	if err != nil || len([]rune(md.ClientName)) != cimdMaxNameLen {
		t.Fatalf("client_name not bounded: %v %d", err, len([]rune(md.ClientName)))
	}
}

func TestCacheTTL(t *testing.T) {
	for _, tc := range []struct {
		h    string
		want time.Duration
	}{
		{"", cimdDefaultTTL},
		{"public, max-age=3600", time.Hour},
		{"max-age=10", cimdMinTTL},
		{"max-age=999999", cimdMaxTTL},
		{"no-store", cimdMinTTL},
		{"no-cache, max-age=7200", cimdMinTTL},
		{"max-age=abc", cimdDefaultTTL},
	} {
		if got := clampTTL(cacheMaxAge(tc.h)); got != tc.want {
			t.Errorf("%q: ttl = %v, want %v", tc.h, got, tc.want)
		}
	}
}

// --- fetch classification ------------------------------------------------------

func TestMetadataFetch_Classification(t *testing.T) {
	var (
		status   = http.StatusOK
		ctype    = "application/json"
		body     = doc(nil)
		cache    = "max-age=600"
		location = ""
		accept   string
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accept = r.Header.Get("Accept")
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Errorf("fetch sent credentials: %v", r.Header)
		}
		if location != "" {
			http.Redirect(w, r, location, http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Cache-Control", cache)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	hc := srv.Client()
	// The production client refuses every redirect (safehttp.WithMaxRedirects(0));
	// reproduce that refusal for the local server it cannot reach.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return safehttp.ErrTooManyRedirects }
	fetch := metadataFetchVia(hc.Do)

	run := func() ([]byte, time.Duration, error) { return fetch(context.Background(), srv.URL+"/meta") }

	got, maxAge, err := run()
	if err != nil || string(got) != body || maxAge != 600*time.Second || accept != "application/json" {
		t.Fatalf("ok fetch: %q %v %v accept=%q", got, maxAge, err, accept)
	}
	ctype = "application/client-metadata+json"
	if _, _, err := run(); err != nil {
		t.Fatalf("+json content type refused: %v", err)
	}
	for _, tc := range []struct {
		name      string
		setup     func()
		transient bool
	}{
		{"server error", func() { status = 503 }, true},
		{"rate limited", func() { status = 429 }, true},
		{"not found", func() { status = 404 }, false},
		{"html", func() { ctype = "text/html" }, false},
		{"too large", func() { body = strings.Repeat(" ", cimdMaxBytes+1) }, false},
		{"redirect", func() { location = "https://elsewhere.example.com/meta" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, ctype, body, location = http.StatusOK, "application/json", doc(nil), ""
			tc.setup()
			_, _, err := run()
			if err == nil {
				t.Fatal("accepted")
			}
			if isTransient(err) != tc.transient {
				t.Fatalf("transient = %v, want %v (%v)", isTransient(err), tc.transient, err)
			}
		})
	}
}

// The real client must refuse an internal address: the document URL is the
// one outbound request this feature adds.
func TestMetadataFetch_GuardRefusesLoopback(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("the guarded client reached a loopback server")
	}))
	defer srv.Close()
	_, _, err := safeMetadataFetch()(context.Background(), srv.URL+"/meta")
	if err == nil || isTransient(err) || !errors.Is(err, safehttp.ErrDisallowedAddress) {
		t.Fatalf("err = %v, want a terminal refusal from the SSRF guard", err)
	}
	if strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("the admin-facing reason leaks the address: %q", err.Error())
	}
}

// --- resolver --------------------------------------------------------------------

func newTestResolver(t *testing.T) (*ClientMetadataResolver, *fakeDocs, *time.Time) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	docs := &fakeDocs{docs: map[string]string{cimdClient: doc(nil)}}
	r := newClientMetadataResolver(rdb, nil, docs.fetch)
	now := time.Now()
	r.now = func() time.Time { return now }
	return r, docs, &now
}

func TestResolver_CachesWhileFresh(t *testing.T) {
	r, docs, now := newTestResolver(t)
	ctx := context.Background()
	for range 3 {
		if _, err := r.Metadata(ctx, cimdClient); err != nil {
			t.Fatal(err)
		}
	}
	if docs.count() != 1 {
		t.Fatalf("fetched %d times while fresh, want 1", docs.count())
	}
	*now = now.Add(cimdDefaultTTL + time.Second)
	if _, err := r.Metadata(ctx, cimdClient); err != nil || docs.count() != 2 {
		t.Fatalf("expired copy not refetched: %v calls=%d", err, docs.count())
	}
}

func TestResolver_TransientFailureKeepsLastGood(t *testing.T) {
	r, docs, now := newTestResolver(t)
	ctx := context.Background()
	if _, err := r.Metadata(ctx, cimdClient); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(cimdDefaultTTL + time.Second)
	docs.err = &metadataError{reason: "down", transient: true}
	md, err := r.Metadata(ctx, cimdClient)
	if err != nil || md.ClientID != cimdClient {
		t.Fatalf("an outage at the client's host dropped a valid document: %v", err)
	}
	// Backed off: the next call does not hit the host again.
	calls := docs.count()
	if _, err := r.Metadata(ctx, cimdClient); err != nil || docs.count() != calls {
		t.Fatalf("no backoff after a failed fetch: %v calls %d→%d", err, calls, docs.count())
	}
}

func TestResolver_InvalidDocumentRevokesAtOnce(t *testing.T) {
	r, docs, now := newTestResolver(t)
	ctx := context.Background()
	if _, err := r.Metadata(ctx, cimdClient); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(cimdDefaultTTL + time.Second)
	docs.set(cimdClient, doc(map[string]any{"client_id": "https://evil.example.com/oauth/client-metadata"}))
	if _, err := r.Metadata(ctx, cimdClient); err == nil {
		t.Fatal("a document whose client_id no longer matches was accepted")
	}
	// The cached copy is gone too: past the backoff, a transient failure
	// cannot resurrect it.
	*now = now.Add(cimdFailBackoff + time.Second)
	r.rdb.Del(ctx, cimdKey("fail", cimdClient))
	docs.err = &metadataError{reason: "down", transient: true}
	if _, err := r.Metadata(ctx, cimdClient); err == nil {
		t.Fatal("the invalidated document came back from the stale cache")
	}
}

func TestResolver_FailureNotCached(t *testing.T) {
	r, docs, _ := newTestResolver(t)
	ctx := context.Background()
	docs.set(cimdClient, "broken")
	if _, err := r.Metadata(ctx, cimdClient); err == nil {
		t.Fatal("accepted a broken document")
	}
	r.rdb.Del(ctx, cimdKey("fail", cimdClient))
	docs.set(cimdClient, doc(nil))
	if _, err := r.Metadata(ctx, cimdClient); err != nil {
		t.Fatalf("a fixed document is still refused — the error was cached: %v", err)
	}
}

func TestResolver_VerifyBypassesCache(t *testing.T) {
	r, docs, _ := newTestResolver(t)
	ctx := context.Background()
	if _, err := r.Metadata(ctx, cimdClient); err != nil {
		t.Fatal(err)
	}
	docs.set(cimdClient, doc(map[string]any{"client_secret": "x"}))
	if err := r.Verify(ctx, cimdClient); err == nil {
		t.Fatal("Verify answered from the cache instead of fetching")
	}
	if err := r.Verify(ctx, "http://client.example.com/x"); err == nil || docs.count() != 2 {
		t.Fatalf("a malformed URL was fetched: %v calls=%d", err, docs.count())
	}
}

// --- engine, end to end -------------------------------------------------------------

func addCIMDApp(t *testing.T, env *rsEnv) {
	t.Helper()
	env.apps.mu.Lock()
	env.apps.apps[cimdClient] = &resolver.AppConfig{ID: 300, TenantID: rsTenant, Protocol: "oidc", ClientType: "native", Status: 1, ClientID: cimdClient}
	env.apps.mu.Unlock()
	env.apps.setConfig(t, cimdClient, map[string]any{
		"token_endpoint_auth_method":     "client_secret_post", // ignored: the document decides
		"grant_types":                    []string{"authorization_code", "refresh_token"},
		"scopes":                         []string{"groups"},
		"resource_server_ids":            []string{fmt.Sprint(rsGatewayID)},
		"jwt_access_token":               true,
		"resource_access_token_lifetime": 300,
	})
	env.docs.set(cimdClient, doc(nil))
}

func TestCIMD_EndToEnd(t *testing.T) {
	env := newRSEnv(t)
	addCIMDApp(t, env)

	code := env.login(cimdClient, withResource(rsGateway))
	status, body := env.exchange(cimdClient, code, withResource(rsGateway))
	if status != http.StatusOK {
		t.Fatalf("exchange: %d %v", status, body)
	}
	if aud := audOf(jwtClaims(t, body["access_token"].(string))); len(aud) != 1 || aud[0] != rsGateway {
		t.Fatalf("aud = %v, want the gateway", aud)
	}
	if status, out := env.refresh(cimdClient, body["refresh_token"].(string), withResource(rsGateway)); status != http.StatusOK {
		t.Fatalf("refresh: %d %v", status, out)
	}
}

// The document's redirect URIs are the client's; the app record holds none.
func TestCIMD_RedirectURIFromDocumentOnly(t *testing.T) {
	env := newRSEnv(t)
	addCIMDApp(t, env)
	resp := env.authorize(cimdClient, url.Values{"redirect_uri": {"https://attacker.example.com/cb"}, "resource": {rsGateway}})
	if loc := resp.Header.Get("Location"); strings.HasPrefix(loc, "https://attacker.example.com") || resp.StatusCode == http.StatusFound {
		t.Fatalf("status=%d Location=%q: a redirect_uri the document does not list was honoured", resp.StatusCode, loc)
	}
}

// §6.1: an unusable document is never answered with a redirect to the client.
func TestCIMD_BadDocumentNoRedirect(t *testing.T) {
	env := newRSEnv(t)
	addCIMDApp(t, env)
	env.docs.set(cimdClient, doc(map[string]any{"client_id": "https://evil.example.com/x"}))
	resp := env.authorize(cimdClient, withResource(rsGateway))
	if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
		t.Fatalf("status=%d Location=%q, want an error page", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// A URL no administrator registered is not fetched: an anonymous request
// cannot make the server call out.
func TestCIMD_UnregisteredURLNotFetched(t *testing.T) {
	env := newRSEnv(t)
	resp := env.authorize("https://unregistered.example.com/meta", withResource(rsGateway))
	if resp.StatusCode != http.StatusBadRequest || env.docs.count() != 0 {
		t.Fatalf("status=%d fetches=%d, want an error page and no fetch", resp.StatusCode, env.docs.count())
	}
}

// A document that later becomes invalid stops the client, refresh included.
func TestCIMD_InvalidatedDocumentStopsRefresh(t *testing.T) {
	env := newRSEnv(t)
	addCIMDApp(t, env)
	code := env.login(cimdClient, withResource(rsGateway))
	_, body := env.exchange(cimdClient, code, withResource(rsGateway))
	later := time.Now().Add(cimdDefaultTTL + time.Minute)
	env.metadata.now = func() time.Time { return later }
	env.docs.set(cimdClient, doc(map[string]any{"client_secret": "x"}))
	if status, _ := env.refresh(cimdClient, body["refresh_token"].(string), withResource(rsGateway)); status == http.StatusOK {
		t.Fatal("refresh succeeded against a document that is no longer valid")
	}
}

// The draft forbids shared secrets; a stray hash on the record must not open one.
func TestCIMD_SecretRefused(t *testing.T) {
	env := newRSEnv(t)
	addCIMDApp(t, env)
	store := NewClientStore(env.apps, nil)
	hash, err := bcrypt.GenerateFromPassword([]byte("anything"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	env.apps.mu.Lock()
	env.apps.apps[cimdClient].ClientSecret = string(hash)
	env.apps.mu.Unlock()
	if err := store.AuthorizeSecret(context.Background(), cimdClient, "anything"); err == nil {
		t.Fatal("a metadata client authenticated with a secret")
	}
}

func TestCIMD_PrivateKeyJWTKeysFromDocument(t *testing.T) {
	env := newRSEnv(t)
	addCIMDApp(t, env)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: "doc-key", Algorithm: "ES256"}}}
	env.docs.set(cimdClient, doc(map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks": set}))
	store := NewClientStore(env.apps, nil).WithClientMetadata(env.metadata)
	key, err := store.ClientKey(context.Background(), "doc-key", cimdClient)
	if err != nil || key.KeyID != "doc-key" {
		t.Fatalf("key = %v, %v; want the document's key", key, err)
	}
	c, err := store.ClientByID(context.Background(), cimdClient)
	if err != nil || c.AuthMethod() != "private_key_jwt" {
		t.Fatalf("auth method from document not applied: %v %v", c, err)
	}
}

func TestCIMD_NotWiredFailsClosed(t *testing.T) {
	env := newRSEnv(t)
	addCIMDApp(t, env)
	if _, err := NewClientStore(env.apps, nil).ClientByID(context.Background(), cimdClient); err == nil {
		t.Fatal("a metadata client resolved with no resolver wired")
	}
}

func TestCIMD_DiscoveryAdvertises(t *testing.T) {
	env := newRSEnv(t)
	resp, err := rsHTTP.Get(env.srv.URL + rsMountPrefix + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var d map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&d)
	if d["client_id_metadata_document_supported"] != true {
		t.Fatalf("client_id_metadata_document_supported = %v", d["client_id_metadata_document_supported"])
	}
}

// A client_id equal to the issuer is refused before anything is fetched.
func TestCIMD_IssuerAsClientIDRefused(t *testing.T) {
	env := newRSEnv(t)
	env.apps.mu.Lock()
	env.apps.apps[rsIssuerURL] = &resolver.AppConfig{ID: 301, TenantID: rsTenant, Protocol: "oidc", ClientType: "native", Status: 1, ClientID: rsIssuerURL}
	env.apps.mu.Unlock()
	env.docs.set(rsIssuerURL, strings.ReplaceAll(doc(nil), cimdClient, rsIssuerURL))
	resp := env.authorize(rsIssuerURL, nil)
	if resp.StatusCode != http.StatusBadRequest || env.docs.count() != 0 {
		t.Fatalf("status=%d fetches=%d, want refused before any fetch", resp.StatusCode, env.docs.count())
	}
}

// The client gets what both its document and the app allow: a document
// without refresh_token yields no refresh token.
func TestCIMD_GrantTypesIntersected(t *testing.T) {
	env := newRSEnv(t)
	addCIMDApp(t, env)
	env.docs.set(cimdClient, doc(map[string]any{"grant_types": []string{"authorization_code"}}))
	code := env.login(cimdClient, withResource(rsGateway))
	status, body := env.exchange(cimdClient, code, withResource(rsGateway))
	if status != http.StatusOK {
		t.Fatalf("exchange: %d %v", status, body)
	}
	if rt, _ := body["refresh_token"].(string); rt != "" {
		t.Fatal("a refresh token was issued although the document does not allow refresh_token")
	}
}

// Whatever the record says, a metadata client is native: its loopback
// redirect URIs only work under that type.
func TestCIMD_ApplicationTypeNative(t *testing.T) {
	env := newRSEnv(t)
	addCIMDApp(t, env)
	env.apps.mu.Lock()
	env.apps.apps[cimdClient].ClientType = "web_app"
	env.apps.mu.Unlock()
	c, err := NewClientStore(env.apps, nil).WithClientMetadata(env.metadata).ClientByID(context.Background(), cimdClient)
	if err != nil || c.ApplicationType() != op.ApplicationTypeNative {
		t.Fatalf("application type = %v (%v), want native", c, err)
	}
}
