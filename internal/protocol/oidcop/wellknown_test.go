package oidcop

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

const wkIssuerPath = "/protocol/oidc"

// wkAliases are every URL that must serve the same document as the canonical
// <issuer>/.well-known/openid-configuration.
var wkAliases = []string{
	"/.well-known/oauth-authorization-server" + wkIssuerPath, // RFC 8414 §3.1 path insertion
	"/.well-known/openid-configuration" + wkIssuerPath,       // OIDC Discovery path insertion
	wkIssuerPath + "/.well-known/oauth-authorization-server", // path appending
}

// wkEngine mounts provider exactly as app/adapters_oidcop.go does.
func wkEngine(provider http.Handler, mw ...gin.HandlerFunc) *gin.Engine {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	group := engine.Group("/protocol")
	group.Use(mw...)
	Mount(group, wkIssuerPath, provider)
	MountWellKnown(engine, wkIssuerPath, provider, mw...)
	return engine
}

func wkGet(t *testing.T, h http.Handler, path string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// Each alias reaches the provider as the canonical discovery path, through the
// discovery filter: the implicit-flow values op hardcodes are stripped there
// too, which only happens if the alias goes through the real chain.
func TestWellKnownAliases_ServeFilteredDiscovery(t *testing.T) {
	var seen []string
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Path)
		if r.URL.Path != oidc.DiscoveryEndpoint {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"issuer":"https://idp.example.com/protocol/oidc","response_types_supported":["code","id_token"]}`))
	})
	engine := wkEngine(inner)

	want := wkGet(t, engine, wkIssuerPath+oidc.DiscoveryEndpoint, nil)
	if want.Code != http.StatusOK {
		t.Fatalf("canonical discovery = %d", want.Code)
	}
	for _, p := range wkAliases {
		seen = nil
		rec := wkGet(t, engine, p, nil)
		if rec.Code != http.StatusOK {
			t.Errorf("%s = %d, want 200", p, rec.Code)
			continue
		}
		if len(seen) != 1 || seen[0] != oidc.DiscoveryEndpoint {
			t.Errorf("%s reached the provider as %v, want [%s]", p, seen, oidc.DiscoveryEndpoint)
		}
		if !bytes.Equal(rec.Body.Bytes(), want.Body.Bytes()) {
			t.Errorf("%s body = %s, want the canonical body %s", p, rec.Body.String(), want.Body.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatalf("%s: decode: %v", p, err)
		}
		if rts, _ := doc["response_types_supported"].([]any); len(rts) != 1 || rts[0] != "code" {
			t.Errorf("%s response_types_supported = %v, want [code] — alias bypassed the discovery filter", p, rts)
		}
	}
}

// Only the issuer's own suffix is claimed. A bare root document would describe
// an issuer without a path — not this one — and anything else under the
// prefixes is not ours to answer.
func TestWellKnownAliases_OnlyExactPaths(t *testing.T) {
	called := false
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})
	engine := wkEngine(inner)

	for _, p := range []string{
		"/.well-known/openid-configuration",
		"/.well-known/oauth-authorization-server",
		"/.well-known/oauth-authorization-server/protocol/other",
		"/.well-known/oauth-authorization-server/protocol/oidc/extra",
		"/.well-known/openid-configuration/protocol",
	} {
		called = false
		rec := wkGet(t, engine, p, nil)
		if rec.Code != http.StatusNotFound || called {
			t.Errorf("%s = %d (provider called: %v), want 404 without reaching the provider", p, rec.Code, called)
		}
	}

	req := httptest.NewRequest(http.MethodPost, wkAliases[0], nil)
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	if called || rec.Code == http.StatusOK {
		t.Errorf("POST %s = %d (provider called: %v), want it refused", wkAliases[0], rec.Code, called)
	}
}

// The middleware handed to MountWellKnown runs on the aliases, preflights
// included — that is how the protocol CORS allow-list covers them.
func TestWellKnownAliases_RunMiddlewareAndAnswerPreflight(t *testing.T) {
	mark := func(c *gin.Context) {
		c.Header("Access-Control-Allow-Origin", "https://sp.example.com")
		c.Next()
	}
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	})
	engine := wkEngine(inner, mark)

	for _, p := range wkAliases[:2] {
		rec := wkGet(t, engine, p, nil)
		got := rec.Result().Header.Values("Access-Control-Allow-Origin")
		if len(got) != 1 || got[0] != "https://sp.example.com" {
			t.Errorf("GET %s Access-Control-Allow-Origin = %v, want exactly the middleware's value", p, got)
		}

		req := httptest.NewRequest(http.MethodOptions, p, nil)
		pre := httptest.NewRecorder()
		engine.ServeHTTP(pre, req)
		if pre.Code != http.StatusNoContent {
			t.Errorf("OPTIONS %s = %d, want 204", p, pre.Code)
		}
		if got := pre.Result().Header.Get("Access-Control-Allow-Origin"); got != "https://sp.example.com" {
			t.Errorf("OPTIONS %s did not run the middleware (ACAO %q)", p, got)
		}
	}
}

// End to end over a real provider: the document served at every alias names
// the configured issuer, whatever Host or X-Forwarded-* the request carries.
func TestWellKnownAliases_RealProvider_IssuerNotFromHost(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	clients := NewClientStore(&fixedAppResolver{}, func(string) string { return "" })
	storage := NewStorage(rdb, rsKeys{key: key}, clients, nil, nil, nil, DefaultConfig())
	var cryptoKey [32]byte
	const issuer = "https://idp.example.com" + wkIssuerPath
	provider, err := NewProvider(issuer, storage, cryptoKey, true, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine := wkEngine(provider)

	for _, p := range wkAliases {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		req.Host = "evil.example.net"
		req.Header.Set("X-Forwarded-Host", "evil.example.net")
		req.Header.Set("X-Forwarded-Proto", "http")
		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, req)
		body := rec.Body.Bytes()
		if rec.Code != http.StatusOK {
			t.Fatalf("%s = %d: %s", p, rec.Code, body)
		}
		var doc oidc.DiscoveryConfiguration
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatalf("%s: decode: %v (%s)", p, err, body)
		}
		if doc.Issuer != issuer {
			t.Errorf("%s issuer = %q, want %q — the issuer must not follow Host / X-Forwarded-*", p, doc.Issuer, issuer)
		}
		if !strings.HasPrefix(doc.TokenEndpoint, issuer+"/") {
			t.Errorf("%s token_endpoint = %q, not under the configured issuer", p, doc.TokenEndpoint)
		}
		if len(doc.CodeChallengeMethodsSupported) == 0 || doc.CodeChallengeMethodsSupported[0] != oidc.CodeChallengeMethodS256 {
			t.Errorf("%s code_challenge_methods_supported = %v, want [S256] (MCP clients refuse without it)", p, doc.CodeChallengeMethodsSupported)
		}
	}
}
