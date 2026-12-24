package oidcop

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/imkerbos/mxid/internal/protocol/resolver"
)

const (
	esPortal    = "https://portal.example.com/"
	esLogoutURL = "https://app.example.com/bye"
)

type endSessionAnswer struct {
	status   int
	location string
	body     string
}

func (e *rsEnv) endSession(method string, params url.Values) endSessionAnswer {
	e.t.Helper()
	target := e.srv.URL + rsMountPrefix + "/end-session"
	var resp *http.Response
	var err error
	if method == http.MethodPost {
		resp, err = rsHTTP.PostForm(target, params)
	} else {
		resp, err = rsHTTP.Get(target + "?" + params.Encode())
	}
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return endSessionAnswer{resp.StatusCode, resp.Header.Get("Location"), string(body)}
}

// newEndSessionEnv has an app with a logout_url and two more addresses, and a
// signed-in user.
func newEndSessionEnv(t *testing.T) (env *rsEnv, idToken, refreshToken string) {
	t.Helper()
	env = newRSEnv(t)
	env.portalHome = esPortal
	env.apps.apps[rsLegacy].LogoutURL = esLogoutURL
	env.apps.apps[rsLegacy].ClientType = "web_app"
	env.apps.apps[rsLegacy].SubjectStrategy = resolver.StrategyPersistentID
	env.apps.apps[rsLegacy].RedirectURIs = []string{"http://127.0.0.1:53111/callback"}
	env.apps.setConfig(t, rsLegacy, map[string]any{
		"token_endpoint_auth_method": "none",
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"post_logout_redirect_uris":  []string{"https://app.example.com/bye2", "https://other.example.com/out?x=1"},
	})
	status, tok := env.exchange(rsLegacy, env.login(rsLegacy, nil), nil)
	if status != http.StatusOK {
		t.Fatalf("exchange = %d %v", status, tok)
	}
	return env, tok["id_token"].(string), tok["refresh_token"].(string)
}

// signedOut reports whether the user's tokens are gone. It spends the token.
func (e *rsEnv) signedOut(refreshToken string) bool {
	status, _ := e.refresh(rsLegacy, refreshToken, nil)
	return status != http.StatusOK
}

func TestEndSession_LandsOnThePortal(t *testing.T) {
	env, idToken, refreshToken := newEndSessionEnv(t)
	hint := url.Values{"id_token_hint": {idToken}}
	for name, tc := range map[string]struct {
		params url.Values
		want   string
	}{
		"nothing":                {url.Values{}, esPortal},
		"client only":            {url.Values{"client_id": {rsLegacy}}, esPortal},
		"address without client": {url.Values{"post_logout_redirect_uri": {"https://evil.example/"}}, esPortal},
		"state":                  {url.Values{"client_id": {rsLegacy}, "state": {"a b"}}, esPortal + "?state=a+b"},
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			if got := env.endSession(method, tc.params); got.status != http.StatusFound || got.location != tc.want {
				t.Errorf("%s %s: %d %q, want 302 to %q", method, name, got.status, got.location, tc.want)
			}
		}
	}
	got := env.endSession(http.MethodGet, hint)
	if out := env.signedOut(refreshToken); got.location != esPortal || !out {
		t.Errorf("signed-in user landed on %q, signed out: %v", got.location, out)
	}

	// The portal address is a runtime setting.
	env.portalHome = "https://sso.example.org/"
	if got := env.endSession(http.MethodGet, url.Values{}); got.location != "https://sso.example.org/" {
		t.Errorf("after the setting changed: landed on %q", got.location)
	}
	// None usable: as before.
	env.portalHome = ""
	if got := env.endSession(http.MethodGet, url.Values{}); got.status != http.StatusFound || got.location != "/" {
		t.Errorf("no portal: %d %q", got.status, got.location)
	}
}

func TestEndSession_RegisteredAddresses(t *testing.T) {
	for _, uri := range []string{esLogoutURL, "https://app.example.com/bye2", "https://other.example.com/out?x=1"} {
		env, idToken, refreshToken := newEndSessionEnv(t)
		got := env.endSession(http.MethodGet, url.Values{"id_token_hint": {idToken}, "post_logout_redirect_uri": {uri}})
		if out := env.signedOut(refreshToken); got.status != http.StatusFound || got.location != uri || !out {
			t.Errorf("%s: %d %q, signed out: %v", uri, got.status, got.location, out)
		}
	}
}

func TestEndSession_UnregisteredAddressLandsOnThePortal(t *testing.T) {
	env, idToken, refreshToken := newEndSessionEnv(t)
	for _, uri := range []string{
		"https://evil.example/",
		"https://app.example.com/bye3",  // extends a registered one
		"https://app.example.com/by",    // cut short
		"https://app.example.com/bye2/", // trailing slash
		"https://app.example.com/bye2?x=1",
		"https://APP.example.com/bye2",
		"http://app.example.com/bye2",
		"https://app.example.com/bye2,https://evil.example/",
		"https://other.example.com/out",
		"*", "//evil.example/", "javascript:alert(1)",
		`{"error":"invalid_request","error_description":"post_logout_redirect_uri invalid"}`,
	} {
		for name, params := range map[string]url.Values{
			"hint":   {"id_token_hint": {idToken}},
			"client": {"client_id": {rsLegacy}},
			"state":  {"client_id": {rsLegacy}, "state": {"https://evil.example/"}},
		} {
			params.Set("post_logout_redirect_uri", uri)
			got := env.endSession(http.MethodGet, params)
			if got.status != http.StatusFound || got.location != esPortal {
				t.Errorf("%s, %s: %d %q %s, want 302 to the portal", uri, name, got.status, got.location, got.body)
			}
		}
	}
	// The request was not valid, so nothing was ended.
	if env.signedOut(refreshToken) {
		t.Error("an invalid request ended the session")
	}
}

// Only that one error is the user's to be spared; the rest are the client's to
// see, and none of them may turn into a redirect.
func TestEndSession_OtherErrorsStay(t *testing.T) {
	env, idToken, refreshToken := newEndSessionEnv(t)
	evil := "https://evil.example/"
	for name, tc := range map[string]struct {
		params url.Values
		status int
	}{
		"bad hint":                       {url.Values{"id_token_hint": {"x.y.z"}}, 400},
		"bad hint, unregistered address": {url.Values{"id_token_hint": {"x.y.z"}, "post_logout_redirect_uri": {evil}}, 400},
		"forged hint":                    {url.Values{"id_token_hint": {idToken[:len(idToken)-6] + "AAAAAA"}}, 400},
		"client mismatch":                {url.Values{"id_token_hint": {idToken}, "client_id": {rsMCPClient}}, 400},
		"client mismatch, unregistered":  {url.Values{"id_token_hint": {idToken}, "client_id": {rsMCPClient}, "post_logout_redirect_uri": {evil}}, 400},
		"unknown client":                 {url.Values{"client_id": {"nope"}, "post_logout_redirect_uri": {evil}}, 500},
		"description names the address":  {url.Values{"id_token_hint": {"post_logout_redirect_uri invalid"}}, 400},
	} {
		got := env.endSession(http.MethodGet, tc.params)
		if got.status != tc.status || got.location != "" || !strings.Contains(got.body, `"error"`) {
			t.Errorf("%s: %d %q %s, want %d with an error body", name, got.status, got.location, got.body, tc.status)
		}
	}
	if env.signedOut(refreshToken) {
		t.Error("an invalid request ended the session")
	}
}

// What saving refuses may still be stored: the key meant nothing before.
func TestPostLogoutRedirectURIs_StoredJunkIsNotRegistered(t *testing.T) {
	for raw, want := range map[string]int{
		`{"post_logout_redirect_uris":["https://a.example.com/","javascript:alert(1)","/x","","https://u@a.example.com/","https://a.example.com/#f"]}`: 2,
		`{"post_logout_redirect_uris":"https://a.example.com/"}`: 1,
		`{"post_logout_redirect_uris":null}`:                     1,
		`{}`:                                                     1,
	} {
		c := &oidcClient{app: &resolver.AppConfig{LogoutURL: esLogoutURL}, cfg: parseClientConfig([]byte(raw))}
		if got := c.PostLogoutRedirectURIs(); len(got) != want || got[0] != esLogoutURL {
			t.Errorf("%s: %q", raw, got)
		}
	}
	c := &oidcClient{app: &resolver.AppConfig{}, cfg: parseClientConfig([]byte(`{"post_logout_redirect_uris":["https://a.example.com/"]}`))}
	if got := c.PostLogoutRedirectURIs(); len(got) != 1 || got[0] != "https://a.example.com/" {
		t.Errorf("without a logout_url: %q", got)
	}
}
