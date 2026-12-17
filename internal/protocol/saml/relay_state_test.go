package saml

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/imkerbos/mxid/internal/protocol/resolver"
	"go.uber.org/zap"
)

// A shortcut-link-shaped deep link: query, '&', '#', and a URL-encoded
// destination — everything that breaks naive handling.
const awsShortcut = "https://d-0000000000.awsapps.com/start/#/console?account_id=111122223333&role_name=ReadOnlyAccess&destination=https%3A%2F%2Fconsole.aws.amazon.com%2Fs3%2Fhome"

func TestValidateDefaultRelayState(t *testing.T) {
	ok := []string{
		"",
		awsShortcut,
		"https://sp.example/landing",
		"HTTPS://sp.example/x",
		"https://sp.example/" + strings.Repeat("a", MaxDefaultRelayStateLen-len("https://sp.example/")),
	}
	for _, v := range ok {
		if err := ValidateDefaultRelayState(v); err != nil {
			t.Errorf("%q: want valid, got %v", v, err)
		}
	}
	bad := []string{
		"http://sp.example/landing",
		"javascript:alert(1)",
		"data:text/html,x",
		"/relative/path",
		"//sp.example/x",
		"https://user:pw@sp.example/x",
		"https:///nohost",
		" https://sp.example/x",
		"https://sp.example/x\n",
		"https://sp.example/x ",
		"https://sp.example/\x00",
		"opaque-token-123",
		"https://sp.example/" + strings.Repeat("a", MaxDefaultRelayStateLen-len("https://sp.example/")+1),
	}
	for _, v := range bad {
		if err := ValidateDefaultRelayState(v); err == nil {
			t.Errorf("%q: want rejected, got valid", v)
		}
	}
}

func TestEffectiveRelayState(t *testing.T) {
	cfg := &SAMLConfig{DefaultRelayState: awsShortcut}
	cases := []struct {
		name             string
		cfg              *SAMLConfig
		requestID, relay string
		want             string
		wantOK           bool
	}{
		{"idp-initiated, none supplied → default", cfg, "", "", awsShortcut, true},
		{"idp-initiated, supplied → kept", cfg, "", "https://other.example/", "https://other.example/", true},
		{"sp-initiated, empty → stays empty", cfg, "id-1", "", "", true},
		{"sp-initiated, supplied → echoed", cfg, "id-1", "sp-opaque", "sp-opaque", true},
		{"no default configured", &SAMLConfig{}, "", "", "", true},
		{"nil config", nil, "", "", "", true},
		{"invalid stored default → dropped", &SAMLConfig{DefaultRelayState: "javascript:alert(1)"}, "", "", "", false},
	}
	for _, tc := range cases {
		got, ok := effectiveRelayState(tc.cfg, tc.requestID, tc.relay)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("%s: got (%q,%v), want (%q,%v)", tc.name, got, ok, tc.want, tc.wantOK)
		}
	}
}

// noSessRes resolves no session, so processSSO bounces to the portal login.
type noSessRes struct{}

func (noSessRes) GetSSOSession(context.Context, string) (*resolver.SSOSession, error) {
	return nil, nil
}
func (noSessRes) GetProtocolSSOSession(context.Context, string) (*resolver.SSOSession, error) {
	return nil, nil
}
func (noSessRes) CreateSSOSession(context.Context, int64, int64, string, string, string) (*resolver.SSOSession, error) {
	return nil, nil
}
func (noSessRes) DeleteSSOSession(context.Context, string) error { return nil }

func relayTestHandler(t *testing.T, cfg map[string]any) *Handler {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	app := &resolver.AppConfig{ID: 9, TenantID: 1, Protocol: "saml", Code: "aws", Status: 1, ProtocolConfig: raw}
	appRes := resolver.NewAppResolver(
		func(context.Context, int64, string) (*resolver.AppConfig, error) { return app, nil },
		func(context.Context, int64) (*resolver.AppConfig, error) { return app, nil },
		func(context.Context, string) (*resolver.AppConfig, error) { return app, nil },
		func(context.Context, int64, string) (*resolver.CertConfig, error) { return nil, nil },
		func(context.Context, int64) ([]*resolver.CertConfig, error) { return nil, nil },
		func(context.Context) ([]*resolver.CertConfig, error) { return nil, nil },
		func(context.Context, int64) (*resolver.CertConfig, error) { return nil, nil },
		func(context.Context) ([]string, error) { return nil, nil },
	)
	return NewHandler("https://idp.example", "", appRes, nil, noSessRes{}, nil, nil, zap.NewNop())
}

// loginRelayState runs processSSO with no session and returns the relay_state
// the login redirect carries, decoded the way the portal reads it
// (URLSearchParams.get).
func loginRelayState(t *testing.T, h *Handler, requestID, relay string) string {
	t.Helper()
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("GET", "/protocol/saml/aws/sso", nil)
	h.processSSO(c, "aws", requestID, relay)
	if w.Code != http.StatusFound {
		t.Fatalf("want 302 to login, got %d (%s)", w.Code, w.Body.String())
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if loc.Fragment != "" {
		t.Fatalf("login URL grew a fragment %q: RelayState leaked out of the query", loc.Fragment)
	}
	q := loc.Query()
	if q.Get("app_code") != "aws" || q.Get("request_id") != requestID {
		t.Fatalf("login URL params mangled: %v", q)
	}
	return q.Get("relay_state")
}

// A portal launch that must sign in first carries the configured deep link,
// intact, through the login bounce.
func TestProcessSSO_DefaultRelayStateSurvivesLoginBounce(t *testing.T) {
	h := relayTestHandler(t, map[string]any{"default_relay_state": awsShortcut})
	if got := loginRelayState(t, h, "", ""); got != awsShortcut {
		t.Fatalf("relay_state = %q, want %q", got, awsShortcut)
	}
}

// SP-initiated: the SP's own RelayState goes through untouched, the default is
// never substituted — and a URL-shaped one is no longer truncated.
func TestProcessSSO_SPRelayStateUntouched(t *testing.T) {
	h := relayTestHandler(t, map[string]any{"default_relay_state": awsShortcut})
	if got := loginRelayState(t, h, "id-1", ""); got != "" {
		t.Fatalf("sp-initiated empty RelayState replaced with %q", got)
	}
	spRS := "https://sp.example/back?a=1&b=2#frag"
	if got := loginRelayState(t, h, "id-1", spRS); got != spRS {
		t.Fatalf("sp RelayState = %q, want %q", got, spRS)
	}
}

// A stored default that fails validation is not sent.
func TestProcessSSO_InvalidDefaultRelayStateDropped(t *testing.T) {
	h := relayTestHandler(t, map[string]any{"default_relay_state": "javascript:alert(1)"})
	if got := loginRelayState(t, h, "", ""); got != "" {
		t.Fatalf("invalid default sent as %q", got)
	}
}
