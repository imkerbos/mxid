package oidcop

import (
	"context"
	"encoding/json"
	"html"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zitadel/oidc/v3/pkg/op"
)

// RFC 9207. Discovery promises iss on every authorization response, and a
// client that reads the promise rejects any response without it — so each
// path that answers to a redirect_uri is pinned here, against the real
// provider.

// issOf returns the iss parameter from wherever the response parameters sit.
func issOf(t *testing.T, location string) (iss string, inFragment bool) {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil {
		t.Fatalf("Location %q: %v", location, err)
	}
	if u.RawFragment != "" || strings.Contains(location, "#") {
		_, frag, _ := strings.Cut(location, "#")
		v, err := url.ParseQuery(frag)
		if err != nil {
			t.Fatalf("fragment of %q: %v", location, err)
		}
		return v.Get("iss"), true
	}
	return u.Query().Get("iss"), false
}

// reachLogin starts an authorization request and returns its id.
func (e *rsEnv) reachLogin(extra url.Values) string {
	e.t.Helper()
	resp := e.authorize(rsMCPClient, mergeValues(withResource(rsGateway), extra))
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Query().Get("authRequestID") == "" {
		e.t.Fatalf("authorize did not reach login: status=%d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	return loc.Query().Get("authRequestID")
}

func (e *rsEnv) callback(id string, done bool, header http.Header) *http.Response {
	e.t.Helper()
	if done {
		if err := e.storage.AuthRequestDone(context.Background(), id, strconv.FormatInt(rsUserID, 10), time.Now(), []string{"pwd"}, ""); err != nil {
			e.t.Fatal(err)
		}
	}
	req, err := http.NewRequest(http.MethodGet, e.srv.URL+rsMountPrefix+"/authorize/callback?id="+url.QueryEscape(id), nil)
	if err != nil {
		e.t.Fatal(err)
	}
	maps.Copy(req.Header, header)
	if h := header.Get("Host"); h != "" {
		req.Host = h
	}
	resp, err := rsHTTP.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp
}

func mergeValues(vs ...url.Values) url.Values {
	out := url.Values{}
	for _, v := range vs {
		maps.Copy(out, v)
	}
	return out
}

func TestIssParam_CodeResponse(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mode     url.Values
		fragment bool
	}{
		{"default query", nil, false},
		{"explicit query", url.Values{"response_mode": {"query"}}, false},
		{"fragment", url.Values{"response_mode": {"fragment"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newRSEnv(t)
			resp := env.callback(env.reachLogin(tc.mode), true, nil)
			resp.Body.Close()
			loc := resp.Header.Get("Location")
			if resp.StatusCode != http.StatusFound || !strings.Contains(loc, "code=") {
				t.Fatalf("status=%d Location=%q, want a code response", resp.StatusCode, loc)
			}
			iss, inFrag := issOf(t, loc)
			if iss != rsIssuerURL {
				t.Fatalf("iss = %q, want the issuer %q exactly (Location %q)", iss, rsIssuerURL, loc)
			}
			if inFrag != tc.fragment {
				t.Fatalf("iss in fragment = %v, want %v: it must sit beside the code (Location %q)", inFrag, tc.fragment, loc)
			}
		})
	}
}

// The code a response carries iss for must still be the one that works.
func TestIssParam_CodeStillExchanges(t *testing.T) {
	env := newRSEnv(t)
	resp := env.callback(env.reachLogin(nil), true, nil)
	resp.Body.Close()
	u, _ := url.Parse(resp.Header.Get("Location"))
	if status, body := env.exchange(rsMCPClient, u.Query().Get("code"), withResource(rsGateway)); status != http.StatusOK {
		t.Fatalf("exchange: %d %v", status, body)
	}
}

func TestIssParam_ErrorResponses(t *testing.T) {
	t.Run("authorize refusal, query", func(t *testing.T) {
		env := newRSEnv(t)
		resp := env.authorize(rsMCPClient, url.Values{"code_challenge": nil, "code_challenge_method": nil})
		loc := resp.Header.Get("Location")
		if !strings.Contains(loc, "error=invalid_request") {
			t.Fatalf("Location = %q, want an error response", loc)
		}
		if iss, _ := issOf(t, loc); iss != rsIssuerURL {
			t.Fatalf("iss = %q, want %q (Location %q)", iss, rsIssuerURL, loc)
		}
	})
	t.Run("authorize refusal, fragment", func(t *testing.T) {
		env := newRSEnv(t)
		resp := env.authorize(rsMCPClient, url.Values{"code_challenge": nil, "code_challenge_method": nil, "response_mode": {"fragment"}})
		loc := resp.Header.Get("Location")
		iss, inFrag := issOf(t, loc)
		if iss != rsIssuerURL || !inFrag {
			t.Fatalf("iss = %q in fragment = %v, want %q in the fragment (Location %q)", iss, inFrag, rsIssuerURL, loc)
		}
	})
	t.Run("callback before login completed", func(t *testing.T) {
		env := newRSEnv(t)
		resp := env.callback(env.reachLogin(nil), false, nil)
		resp.Body.Close()
		loc := resp.Header.Get("Location")
		if !strings.Contains(loc, "error=") {
			t.Fatalf("status=%d Location=%q, want an error response", resp.StatusCode, loc)
		}
		if iss, _ := issOf(t, loc); iss != rsIssuerURL {
			t.Fatalf("iss = %q, want %q (Location %q)", iss, rsIssuerURL, loc)
		}
	})
}

// The redirect to the login page is not an authorization response; iss there
// would be noise on our own URL.
func TestIssParam_LoginRedirectUntouched(t *testing.T) {
	env := newRSEnv(t)
	resp := env.authorize(rsMCPClient, withResource(rsGateway))
	loc := resp.Header.Get("Location")
	if !strings.Contains(loc, "authRequestID=") || strings.Contains(loc, "iss=") {
		t.Fatalf("Location = %q, want the login redirect without iss", loc)
	}
}

// iss comes from the issuer setting, never the request's Host.
func TestIssParam_IgnoresForgedHost(t *testing.T) {
	env := newRSEnv(t)
	id := env.reachLogin(nil)
	h := http.Header{}
	h.Set("Host", "attacker.example")
	h.Set("X-Forwarded-Host", "attacker.example")
	h.Set("X-Forwarded-Proto", "http")
	h.Set("Forwarded", "host=attacker.example;proto=http")
	resp := env.callback(id, true, h)
	resp.Body.Close()
	if iss, _ := issOf(t, resp.Header.Get("Location")); iss != rsIssuerURL {
		t.Fatalf("iss = %q, want %q whatever the Host says", iss, rsIssuerURL)
	}
}

var hiddenInput = regexp.MustCompile(`<input type="hidden" name="([a-z_]+)" value="([^"]*)"`)

func TestIssParam_FormPost(t *testing.T) {
	env := newRSEnv(t)
	resp := env.callback(env.reachLogin(url.Values{"response_mode": {"form_post"}}), true, nil)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want the form_post page", resp.StatusCode)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store: the page carries a code", cc)
	}
	if !strings.Contains(string(body), `action="http://127.0.0.1:53111/callback"`) {
		t.Fatalf("form does not post to the registered redirect_uri:\n%s", body)
	}
	fields := map[string]string{}
	for _, m := range hiddenInput.FindAllStringSubmatch(string(body), -1) {
		fields[m[1]] = html.UnescapeString(m[2])
	}
	if fields["iss"] != rsIssuerURL {
		t.Fatalf("iss field = %q, want %q:\n%s", fields["iss"], rsIssuerURL, body)
	}
	if fields["state"] != "st" || fields["code"] == "" {
		t.Fatalf("fields = %v, want state and code", fields)
	}
	if status, out := env.exchange(rsMCPClient, fields["code"], withResource(rsGateway)); status != http.StatusOK {
		t.Fatalf("form_post code does not exchange: %d %v", status, out)
	}
}

func TestIssParam_DiscoveryAdvertises(t *testing.T) {
	env := newRSEnv(t)
	resp, err := rsHTTP.Get(env.srv.URL + rsMountPrefix + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc["authorization_response_iss_parameter_supported"] != true {
		t.Fatalf("authorization_response_iss_parameter_supported = %v, want true", doc["authorization_response_iss_parameter_supported"])
	}
	if doc["issuer"] != rsIssuerURL {
		t.Fatalf("issuer = %v; the responses' iss must equal it", doc["issuer"])
	}
}

// An error document is not discovery and must not gain the flag.
func TestFilterDiscoveryBody_FlagOnlyOnDiscovery(t *testing.T) {
	out, ok := filterDiscoveryBody([]byte(`{"error":"server_error"}`))
	if !ok || strings.Contains(string(out), "iss_parameter") {
		t.Fatalf("filtered error body = %s", out)
	}
}

func TestWithIssuerParam(t *testing.T) {
	const iss = "https://id.example.com/protocol/oidc"
	for _, tc := range []struct{ name, in, want string }{
		{"login redirect", "/login?authRequestID=1", "/login?authRequestID=1"},
		{"plain url", "https://app.example.com/", "https://app.example.com/"},
		{"query code", "https://app.example.com/cb?code=c&state=s",
			"https://app.example.com/cb?code=c&iss=https%3A%2F%2Fid.example.com%2Fprotocol%2Foidc&state=s"},
		{"query error", "https://app.example.com/cb?error=access_denied",
			"https://app.example.com/cb?error=access_denied&iss=https%3A%2F%2Fid.example.com%2Fprotocol%2Foidc"},
		{"registered iss replaced", "https://app.example.com/cb?iss=x&code=c",
			"https://app.example.com/cb?code=c&iss=https%3A%2F%2Fid.example.com%2Fprotocol%2Foidc"},
		{"fragment appended, op's part untouched", "https://app.example.com/cb#code=c&state=a%253Ab",
			"https://app.example.com/cb#code=c&state=a%253Ab&iss=https%3A%2F%2Fid.example.com%2Fprotocol%2Foidc"},
		{"fragment without response params", "https://app.example.com/cb#x=1", "https://app.example.com/cb#x=1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := withIssuerParam(tc.in, iss); got != tc.want {
				t.Fatalf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
	if got := withIssuerParam("https://app.example.com/cb?code=c", ""); got != "https://app.example.com/cb?code=c" {
		t.Fatalf("empty issuer changed the Location: %q", got)
	}
}

// The declined-consent response leaves through the login bridge, outside op.
type issuerFakeAuthorizer struct{ fakeAuthorizer }

func (issuerFakeAuthorizer) IssuerFromRequest(*http.Request) string { return rsIssuerURL }

// The bridge finds the issuer by this method; the real provider must have it.
var _ interface{ IssuerFromRequest(*http.Request) string } = (*op.Provider)(nil)

func TestIssParam_BridgeDenial(t *testing.T) {
	storage, confirm, authReqID, apps, sessions := newConfirmTestFixture(t, false)
	bridge := newConfirmBridge(storage, confirm, apps, sessions)
	bridge.authorizer = &issuerFakeAuthorizer{}

	loc := runDenyHandle(bridge, authReqID).Header().Get("Location")
	if !strings.Contains(loc, "error=access_denied") {
		t.Fatalf("Location = %q, want access_denied", loc)
	}
	if iss, _ := issOf(t, loc); iss != rsIssuerURL {
		t.Fatalf("iss = %q, want %q (Location %q)", iss, rsIssuerURL, loc)
	}
}
