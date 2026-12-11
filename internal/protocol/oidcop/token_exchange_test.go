package oidcop

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"golang.org/x/crypto/bcrypt"

	"github.com/imkerbos/mxid/internal/protocol/resolver"
	"github.com/imkerbos/mxid/pkg/event"
)

// RFC 8693 token exchange, end to end through the real op stack like
// resource_test.go. The gateway resource (rsGateway) is what users' tokens are
// bound to; the other resource (rsOther) is the upstream the actor exchanges
// them for.

const (
	xActor     = "gateway-exchanger"
	xActorID   = int64(300)
	xGrantType = "urn:ietf:params:oauth:grant-type:token-exchange"
)

// xSecret is the actor's client secret, drawn per run so no secret is written
// into the source.
var xSecret = rand.Text()

func actorConfig(over map[string]any) map[string]any {
	cfg := map[string]any{
		"token_endpoint_auth_method":     "client_secret_basic",
		"grant_types":                    []string{"client_credentials"},
		"resource_server_ids":            []string{strconv.FormatInt(rsOtherID, 10)},
		"jwt_access_token":               true,
		"resource_access_token_lifetime": 120,
		"token_exchange_enabled":         true,
		"exchange_subject_resource_ids":  []string{strconv.FormatInt(rsGatewayID, 10)},
		"exchange_scope_map":             map[string][]string{"gw:read": {"up:read"}},
		"claim_mappers":                  []map[string]any{{"claim": "dept", "source": "user.username"}},
	}
	for k, v := range over {
		if v == nil {
			delete(cfg, k)
			continue
		}
		cfg[k] = v
	}
	return cfg
}

func newExchangeEnv(t *testing.T) *rsEnv {
	t.Helper()
	e := newRSEnv(t)
	hash, err := bcrypt.GenerateFromPassword([]byte(xSecret), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	e.apps.mu.Lock()
	e.apps.apps[xActor] = &resolver.AppConfig{ID: xActorID, TenantID: rsTenant, Protocol: "oidc", ClientType: "web_app", Status: 1, ClientID: xActor, ClientSecret: string(hash)}
	e.apps.mu.Unlock()
	e.apps.setConfig(t, xActor, actorConfig(nil))
	declareScopes(e, []string{"gw:read", "gw:only"}, []string{"up:read", "up:write"})
	for _, typ := range []string{event.OIDCTokenExchanged, event.OIDCTokenExchangeDenied} {
		e.storage.events.Subscribe(typ, func(_ context.Context, ev event.Event) {
			e.mu.Lock()
			e.events = append(e.events, ev)
			e.mu.Unlock()
		})
	}
	return e
}

// userTokens logs the user in through the gateway client and returns the
// token response.
func userTokens(t *testing.T, e *rsEnv) map[string]any {
	t.Helper()
	code := e.login(rsMCPClient, withScope("openid groups offline_access gw:read gw:only", rsGateway))
	status, body := e.exchange(rsMCPClient, code, nil)
	if status != http.StatusOK {
		t.Fatalf("login token = %d %v", status, body)
	}
	return body
}

func (e *rsEnv) tokenExchange(user, pass string, form url.Values) (int, map[string]any) {
	e.t.Helper()
	f := url.Values{"grant_type": {xGrantType}}
	for k, v := range form {
		f[k] = v
	}
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+rsMountPrefix+"/token", strings.NewReader(f.Encode()))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(user, pass)
	resp, err := rsHTTP.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

// exchangeForm is a valid request for the upstream with subject tok.
func exchangeForm(tok string) url.Values {
	return url.Values{
		"subject_token":      {tok},
		"subject_token_type": {string(oidc.AccessTokenType)},
		"audience":           {rsOther},
	}
}

func (e *rsEnv) exchangeDenials() []string {
	var out []string
	for _, p := range e.eventsOf(event.OIDCTokenExchangeDenied) {
		out = append(out, p["reason"].(string))
	}
	return out
}

func TestTokenExchange_Issues(t *testing.T) {
	e := newExchangeEnv(t)
	user := userTokens(t, e)
	subject := user["access_token"].(string)
	subjectClaims := jwtClaims(t, subject)

	form := exchangeForm(subject)
	form.Set("resource", rsOther) // allowed alongside audience when equal
	status, body := e.tokenExchange(xActor, xSecret, form)
	if status != http.StatusOK {
		t.Fatalf("exchange = %d %v", status, body)
	}
	if body["issued_token_type"] != string(oidc.AccessTokenType) || body["token_type"] != "Bearer" {
		t.Errorf("issued_token_type/token_type = %v/%v", body["issued_token_type"], body["token_type"])
	}
	for _, k := range []string{"refresh_token", "id_token"} {
		if v, ok := body[k]; ok && v != "" {
			t.Errorf("exchange returned %s", k)
		}
	}
	if got := responseScopes(body); !slices.Equal(got, []string{"up:read"}) {
		t.Errorf("response scope = %v, want [up:read]", got)
	}

	at := jwtClaims(t, body["access_token"].(string))
	if aud := audOf(at); !slices.Equal(aud, []string{rsOther}) {
		t.Errorf("aud = %v, want [%s]", aud, rsOther)
	}
	if at["sub"] != subjectClaims["sub"] || at["sub"] != strconv.FormatInt(rsUserID, 10) {
		t.Errorf("sub = %v, want the user", at["sub"])
	}
	if at["client_id"] != xActor {
		t.Errorf("client_id = %v, want %s", at["client_id"], xActor)
	}
	if act, _ := at["act"].(map[string]any); act["sub"] != xActor {
		t.Errorf("act = %v, want sub=%s", at["act"], xActor)
	}
	if _, ok := at["azp"]; ok {
		t.Error("exchanged token carries azp")
	}
	if at["token_use"] != "access" {
		t.Errorf("token_use = %v", at["token_use"])
	}
	if at["scope"] != "up:read" {
		t.Errorf("scope claim = %v, want up:read", at["scope"])
	}
	if g, _ := at["groups"].([]any); len(g) != 1 || g[0] != "sre" {
		t.Errorf("groups = %v, want [sre]", at["groups"])
	}
	if at["preferred_username"] != "alice" {
		t.Errorf("preferred_username = %v, want alice", at["preferred_username"])
	}
	// The gateway app's roles and mapped claims stay with the gateway.
	for _, k := range []string{"app_roles", "dept"} {
		if _, ok := at[k]; ok {
			t.Errorf("exchanged token carries %s", k)
		}
	}
	if life := at["exp"].(float64) - at["iat"].(float64); life > 120 || life < 110 {
		t.Errorf("lifetime %v, want the actor's 120s", life)
	}
	if at["jti"] == subjectClaims["jti"] {
		t.Error("exchanged token reuses the subject's jti")
	}

	var rec accessToken
	if ok, err := e.storage.getJSON(context.Background(), kToken(at["jti"].(string)), &rec); err != nil || !ok {
		t.Fatalf("exchanged token not stored: %v %v", ok, err)
	}
	if rec.Actor != xActor || rec.SubjectTokenID != subjectClaims["jti"] || rec.ResourceID != rsOtherID {
		t.Errorf("stored record = %+v", rec)
	}

	ev := e.eventsOf(event.OIDCTokenExchanged)
	if len(ev) != 1 {
		t.Fatalf("exchanged events = %v", ev)
	}
	want := map[string]any{"client_id": xActor, "user_id": strconv.FormatInt(rsUserID, 10), "resource": rsOther,
		"subject_client_id": rsMCPClient, "subject_token_id": subjectClaims["jti"], "scope": "up:read"}
	for k, v := range want {
		if ev[0][k] != v {
			t.Errorf("event %s = %v, want %v", k, ev[0][k], v)
		}
	}
	for k, v := range ev[0] {
		if s, ok := v.(string); ok && (s == subject || s == body["access_token"]) {
			t.Errorf("event field %s holds a token", k)
		}
	}
}

// The exchanged token never outlives the one presented.
func TestTokenExchange_LifetimeCappedBySubject(t *testing.T) {
	e := newExchangeEnv(t)
	e.apps.setConfig(t, xActor, actorConfig(map[string]any{"resource_access_token_lifetime": 600}))
	subject := userTokens(t, e)["access_token"].(string)
	subjectExp := jwtClaims(t, subject)["exp"].(float64)
	status, body := e.tokenExchange(xActor, xSecret, exchangeForm(subject))
	if status != http.StatusOK {
		t.Fatalf("exchange = %d %v", status, body)
	}
	if exp := jwtClaims(t, body["access_token"].(string))["exp"].(float64); exp > subjectExp {
		t.Errorf("exchanged exp %v is after the subject's %v", exp, subjectExp)
	}
}

func TestTokenExchange_Refusals(t *testing.T) {
	type tc struct {
		name   string
		setup  func(t *testing.T, e *rsEnv)
		form   func(t *testing.T, e *rsEnv, user map[string]any) url.Values
		error  string
		denial string // OIDCTokenExchangeDenied reason; "" when another event records it
		rsDeny string // OIDCResourceDenied reason
	}
	subjectForm := func(_ *testing.T, _ *rsEnv, user map[string]any) url.Values {
		return exchangeForm(user["access_token"].(string))
	}
	with := func(k string, v ...string) func(*testing.T, *rsEnv, map[string]any) url.Values {
		return func(t *testing.T, e *rsEnv, user map[string]any) url.Values {
			f := subjectForm(t, e, user)
			if len(v) == 0 {
				f.Del(k)
			} else {
				f[k] = v
			}
			return f
		}
	}
	actorCfg := func(over map[string]any) func(*testing.T, *rsEnv) {
		return func(t *testing.T, e *rsEnv) { e.apps.setConfig(t, xActor, actorConfig(over)) }
	}
	cases := []tc{
		{name: "not enabled", setup: actorCfg(map[string]any{"token_exchange_enabled": false}), form: subjectForm, error: "unauthorized_client", denial: "not_enabled"},
		{name: "grant type listed but not enabled", setup: actorCfg(map[string]any{"token_exchange_enabled": nil, "grant_types": []string{xGrantType}}), form: subjectForm, error: "unauthorized_client", denial: "not_enabled"},
		{name: "post auth configured", setup: actorCfg(map[string]any{"token_endpoint_auth_method": "client_secret_post"}), form: subjectForm, error: "unauthorized_client", denial: "not_enabled"},
		{name: "opaque actor tokens", setup: actorCfg(map[string]any{"jwt_access_token": false}), form: subjectForm, error: "unauthorized_client", denial: "not_jwt"},
		{name: "actor token", form: func(t *testing.T, e *rsEnv, u map[string]any) url.Values {
			f := subjectForm(t, e, u)
			f.Set("actor_token", u["access_token"].(string))
			f.Set("actor_token_type", string(oidc.AccessTokenType))
			return f
		}, error: "invalid_request"}, // screened before client authentication, so not audited here
		{name: "refresh token requested", form: with("requested_token_type", string(oidc.RefreshTokenType)), error: "invalid_request", denial: "requested_token_type"},
		{name: "id token requested", form: with("requested_token_type", string(oidc.IDTokenType)), error: "invalid_request", denial: "requested_token_type"},
		{name: "jwt requested", form: with("requested_token_type", string(oidc.JWTTokenType)), error: "invalid_request", denial: "requested_token_type"},
		{name: "refresh token as subject", form: func(_ *testing.T, _ *rsEnv, u map[string]any) url.Values {
			f := exchangeForm(u["refresh_token"].(string))
			f.Set("subject_token_type", string(oidc.RefreshTokenType))
			return f
		}, error: "invalid_request", denial: "subject_token_type"},
		{name: "id token as subject", form: func(_ *testing.T, _ *rsEnv, u map[string]any) url.Values {
			f := exchangeForm(u["id_token"].(string))
			f.Set("subject_token_type", string(oidc.IDTokenType))
			return f
		}, error: "invalid_request", denial: "subject_token_type"},
		{name: "id token typed as access token", form: func(_ *testing.T, _ *rsEnv, u map[string]any) url.Values {
			return exchangeForm(u["id_token"].(string))
		}, error: "invalid_request", denial: "subject_token_unknown"},
		{name: "opaque subject", form: func(t *testing.T, e *rsEnv, _ map[string]any) url.Values {
			// The legacy client's tokens are opaque; zitadel decrypts them
			// into an id with no claims.
			code := e.login(rsLegacy, nil)
			status, body := e.exchange(rsLegacy, code, nil)
			if status != http.StatusOK {
				t.Fatalf("legacy login = %d %v", status, body)
			}
			return exchangeForm(body["access_token"].(string))
		}, error: "invalid_request"}, // screened: zitadel would crash on it
		{name: "subject not bound to a resource", form: func(t *testing.T, e *rsEnv, _ map[string]any) url.Values {
			code := e.login(rsMCPClient, nil)
			status, body := e.exchange(rsMCPClient, code, nil)
			if status != http.StatusOK {
				t.Fatalf("unbound login = %d %v", status, body)
			}
			return exchangeForm(body["access_token"].(string))
		}, error: "invalid_request", denial: "subject_token_unbound"},
		{name: "stored record names another user", form: func(t *testing.T, e *rsEnv, u map[string]any) url.Values {
			jti := jwtClaims(t, u["access_token"].(string))["jti"].(string)
			var rec accessToken
			if ok, err := e.storage.getJSON(context.Background(), kToken(jti), &rec); err != nil || !ok {
				t.Fatalf("record: %v %v", ok, err)
			}
			rec.Subject = "43"
			if err := e.storage.setJSON(context.Background(), kToken(jti), &rec, time.Minute); err != nil {
				t.Fatal(err)
			}
			return subjectForm(t, e, u)
		}, error: "invalid_request", denial: "subject_token_mismatch"},
		{name: "stored record expired", form: func(t *testing.T, e *rsEnv, u map[string]any) url.Values {
			jti := jwtClaims(t, u["access_token"].(string))["jti"].(string)
			var rec accessToken
			if ok, err := e.storage.getJSON(context.Background(), kToken(jti), &rec); err != nil || !ok {
				t.Fatalf("record: %v %v", ok, err)
			}
			rec.Expiration = time.Now().Add(-time.Second)
			if err := e.storage.setJSON(context.Background(), kToken(jti), &rec, time.Minute); err != nil {
				t.Fatal(err)
			}
			return subjectForm(t, e, u)
		}, error: "invalid_request", denial: "subject_token_expired"},
		{name: "garbage subject", form: func(*testing.T, *rsEnv, map[string]any) url.Values {
			return exchangeForm("not-a-token")
		}, error: "invalid_request"},
		{name: "revoked subject", form: func(t *testing.T, e *rsEnv, u map[string]any) url.Values {
			jti := jwtClaims(t, u["access_token"].(string))["jti"].(string)
			if err := e.storage.rdb.Del(context.Background(), kToken(jti)).Err(); err != nil {
				t.Fatal(err)
			}
			return subjectForm(t, e, u)
		}, error: "invalid_request", denial: "subject_token_unknown"},
		{name: "subject resource not exchangeable", setup: actorCfg(map[string]any{"exchange_subject_resource_ids": []string{strconv.FormatInt(rsOtherID, 10)}}), form: subjectForm, error: "invalid_request", denial: "subject_resource_not_allowed"},
		{name: "subject allowlist malformed", setup: actorCfg(map[string]any{"exchange_subject_resource_ids": []string{"09001"}}), form: subjectForm, error: "invalid_request", denial: "bad_subject_allowlist"},
		{name: "subject resource disabled", form: func(t *testing.T, e *rsEnv, u map[string]any) url.Values {
			e.registry.set(func(rows []resolver.ResourceServer) { rows[0].Enabled = false })
			return subjectForm(t, e, u)
		}, error: "invalid_request", denial: "subject_resource_unavailable"},
		{name: "subject client disabled", form: func(t *testing.T, e *rsEnv, u map[string]any) url.Values {
			e.apps.mu.Lock()
			e.apps.apps[rsMCPClient].Status = 0
			e.apps.mu.Unlock()
			return subjectForm(t, e, u)
		}, error: "invalid_request", denial: "subject_client_unavailable"},
		{name: "subject client lost the resource", form: func(t *testing.T, e *rsEnv, u map[string]any) url.Values {
			e.apps.setConfig(t, rsMCPClient, map[string]any{
				"token_endpoint_auth_method": "none", "jwt_access_token": true,
				"resource_server_ids": []string{strconv.FormatInt(rsOtherID, 10)},
			})
			return subjectForm(t, e, u)
		}, error: "invalid_request", denial: "subject_client_not_allowed"},
		{name: "user disabled", form: func(t *testing.T, e *rsEnv, u map[string]any) url.Values {
			e.identity.mu.Lock()
			e.identity.users[rsUserID].Status = 0
			e.identity.mu.Unlock()
			return subjectForm(t, e, u)
		}, error: "invalid_request", denial: "user_inactive"},
		{name: "user lost access", form: func(t *testing.T, e *rsEnv, u map[string]any) url.Values {
			e.access.mu.Lock()
			e.access.allowed = false
			e.access.mu.Unlock()
			return subjectForm(t, e, u)
		}, error: "invalid_request", denial: "access_denied"},
		{name: "no audience", form: with("audience"), error: "invalid_target", denial: "target_count"},
		{name: "resource only", form: func(t *testing.T, e *rsEnv, u map[string]any) url.Values {
			f := subjectForm(t, e, u)
			f.Del("audience")
			f.Set("resource", rsOther)
			return f
		}, error: "invalid_target", denial: "target_count"},
		{name: "two audiences", form: with("audience", rsOther, rsGateway), error: "invalid_target", denial: "target_count"},
		{name: "resource differs", form: func(t *testing.T, e *rsEnv, u map[string]any) url.Values {
			f := subjectForm(t, e, u)
			f.Set("resource", rsGateway)
			return f
		}, error: "invalid_target", denial: "target_mismatch"},
		// zitadel signs aud from the audience as sent, so only the registered
		// form may be named there.
		{name: "audience in another case", form: with("audience", "HTTPS://OTHER.EXAMPLE.COM"),
			error: "invalid_target", denial: "target_not_registered_form"},
		{name: "target not allowed", form: with("audience", rsGateway), error: "invalid_target", rsDeny: "not_allowed"},
		{name: "target disabled", form: func(t *testing.T, e *rsEnv, u map[string]any) url.Values {
			e.registry.set(func(rows []resolver.ResourceServer) { rows[1].Enabled = false })
			return subjectForm(t, e, u)
		}, error: "invalid_target", rsDeny: "disabled"},
		{name: "target is the subject's resource",
			setup: actorCfg(map[string]any{"resource_server_ids": []string{strconv.FormatInt(rsOtherID, 10), strconv.FormatInt(rsGatewayID, 10)}}),
			form:  with("audience", rsGateway), error: "invalid_target", denial: "target_is_subject"},
		{name: "target scope not mapped", form: with("scope", "up:write"), error: "invalid_scope", denial: "scope_not_available"},
		{name: "subject scope itself", form: with("scope", "gw:read"), error: "invalid_scope", denial: "scope_not_available"},
		{name: "mapped and unmapped", form: with("scope", "up:read up:write"), error: "invalid_scope", denial: "scope_not_available"},
		{name: "identity scope", form: with("scope", "openid"), error: "invalid_scope", denial: "scope_not_available"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newExchangeEnv(t)
			user := userTokens(t, e)
			if c.setup != nil {
				c.setup(t, e)
			}
			status, body := e.tokenExchange(xActor, xSecret, c.form(t, e, user))
			if status == http.StatusOK || body["error"] != c.error {
				t.Fatalf("status %d body %v, want error %s", status, body, c.error)
			}
			if _, ok := body["access_token"]; ok {
				t.Fatal("refusal carried an access token")
			}
			if c.denial != "" {
				if got := e.exchangeDenials(); !slices.Contains(got, c.denial) {
					t.Errorf("exchange denials %v, want %s", got, c.denial)
				}
			}
			if c.rsDeny != "" {
				if got := e.deniedReasons(); !slices.Contains(got, c.rsDeny) {
					t.Errorf("resource denials %v, want %s", got, c.rsDeny)
				}
			}
			e.mu.Lock()
			defer e.mu.Unlock()
			for _, ev := range e.events {
				if ev.Type == event.OIDCTokenExchanged {
					t.Error("refusal published an exchanged event")
				}
			}
		})
	}
}

func TestTokenExchange_ClientAuthentication(t *testing.T) {
	e := newExchangeEnv(t)
	subject := userTokens(t, e)["access_token"].(string)
	if status, body := e.tokenExchange(xActor, "wrong", exchangeForm(subject)); status == http.StatusOK || body["error"] != "invalid_client" {
		t.Errorf("wrong secret: %d %v", status, body)
	}
	// client_secret_post is not read by zitadel's exchange handler.
	f := exchangeForm(subject)
	f.Set("grant_type", xGrantType)
	f.Set("client_id", xActor)
	f.Set("client_secret", xSecret)
	if status, body := e.token(f); status == http.StatusOK {
		t.Errorf("client_secret_post accepted: %v", body)
	}
	// The user's own (public) client cannot exchange.
	if status, body := e.tokenExchange(rsMCPClient, "", exchangeForm(subject)); status == http.StatusOK {
		t.Errorf("public client exchanged: %v", body)
	}
}

// An exchanged token is not a subject for another exchange, even when the
// actor is configured to accept tokens of the upstream.
func TestTokenExchange_NoChaining(t *testing.T) {
	e := newExchangeEnv(t)
	subject := userTokens(t, e)["access_token"].(string)
	status, body := e.tokenExchange(xActor, xSecret, exchangeForm(subject))
	if status != http.StatusOK {
		t.Fatalf("first exchange = %d %v", status, body)
	}
	e.apps.setConfig(t, xActor, actorConfig(map[string]any{
		"exchange_subject_resource_ids": []string{strconv.FormatInt(rsOtherID, 10)},
		"resource_server_ids":           []string{strconv.FormatInt(rsGatewayID, 10)},
	}))
	f := exchangeForm(body["access_token"].(string))
	f.Set("audience", rsGateway)
	status, body = e.tokenExchange(xActor, xSecret, f)
	if status == http.StatusOK || body["error"] != "invalid_request" {
		t.Fatalf("chained exchange = %d %v", status, body)
	}
	if got := e.exchangeDenials(); !slices.Contains(got, "subject_token_exchanged") {
		t.Errorf("denials %v, want subject_token_exchanged", got)
	}
}

// A malformed body must be answered, not crash the handler: zitadel's
// exchange parser does not return after reporting a parse error.
func TestTokenExchange_MalformedBody(t *testing.T) {
	e := newExchangeEnv(t)
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+rsMountPrefix+"/token",
		strings.NewReader("grant_type="+url.QueryEscape(xGrantType)+"&subject_token=%zz&audience=%"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(xActor, xSecret)
	resp, err := rsHTTP.Do(req)
	if err != nil {
		t.Fatalf("request failed (handler crashed?): %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.StatusCode >= 500 {
		t.Errorf("status %d", resp.StatusCode)
	}
}

func TestTokenExchange_Discovery(t *testing.T) {
	e := newExchangeEnv(t)
	resp, err := rsHTTP.Get(e.srv.URL + rsMountPrefix + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	grants, _ := doc["grant_types_supported"].([]any)
	if !slices.Contains(grants, any(xGrantType)) {
		t.Errorf("grant_types_supported = %v, lacks token exchange", grants)
	}
}

func TestTokenExchange_GrantTypes(t *testing.T) {
	on := &oidcClient{cfg: clientConfig{GrantTypes: []string{"client_credentials"}, TokenExchangeEnabled: true, TokenEndpointAuthMode: "client_secret_basic"}}
	if !slices.Contains(on.GrantTypes(), oidc.GrantTypeTokenExchange) {
		t.Error("enabled client lacks the token-exchange grant")
	}
	listed := &oidcClient{cfg: clientConfig{GrantTypes: []string{"client_credentials", xGrantType}}}
	if slices.Contains(listed.GrantTypes(), oidc.GrantTypeTokenExchange) {
		t.Error("grant_types alone granted token exchange")
	}
	md := &oidcClient{cfg: clientConfig{TokenExchangeEnabled: true, TokenEndpointAuthMode: "client_secret_basic"}, md: &clientMetadata{}}
	if md.exchangeEnabled() {
		t.Error("a metadata-document client may exchange")
	}
}

// fakeExchangeRequest stands in for zitadel's request in direct calls.
type fakeExchangeRequest struct {
	op.TokenExchangeRequest
	client, subject string
	audience        []string
	actorToken      string
}

func (f fakeExchangeRequest) GetExchangeSubjectTokenIDOrToken() string { return "" }
func (f fakeExchangeRequest) GetExchangeActorTokenIDOrToken() string   { return f.actorToken }
func (f fakeExchangeRequest) GetExchangeActorTokenType() oidc.TokenType {
	if f.actorToken == "" {
		return ""
	}
	return oidc.AccessTokenType
}

func (f fakeExchangeRequest) GetClientID() string   { return f.client }
func (f fakeExchangeRequest) GetSubject() string    { return f.subject }
func (f fakeExchangeRequest) GetAudience() []string { return f.audience }
func (f fakeExchangeRequest) GetScopes() []string   { return nil }

// The steps after validation refuse to run without its decision, so no path
// can mint or sign an exchanged token that was not checked.
func TestTokenExchange_LaterStepsRequireValidation(t *testing.T) {
	e := newExchangeEnv(t)
	ctx := context.Background()
	req := fakeExchangeRequest{client: xActor, subject: strconv.FormatInt(rsUserID, 10), audience: []string{rsOther}}

	if _, _, err := e.storage.CreateAccessToken(ctx, req); err == nil {
		t.Error("CreateAccessToken minted an unvalidated exchange")
	}
	if _, err := e.storage.GetPrivateClaimsFromTokenExchangeRequest(ctx, req); err == nil {
		t.Error("claims built for an unvalidated exchange")
	}
	if err := e.storage.CreateTokenExchangeRequest(ctx, req); err == nil {
		t.Error("CreateTokenExchangeRequest accepted an unvalidated exchange")
	}
	if _, _, _, err := e.storage.CreateAccessAndRefreshTokens(ctx, req, ""); err == nil {
		t.Error("refresh token minted for an exchange")
	}
	if err := e.storage.SetUserinfoFromTokenExchangeRequest(ctx, &oidc.UserInfo{}, req); err == nil {
		t.Error("userinfo served for an exchange")
	}
	if err := e.storage.ValidateTokenExchangeRequest(ctx, req); err == nil {
		t.Error("validated without the request holder")
	}
	// An actor token that got past the HTTP screen is still refused.
	withHolder := context.WithValue(ctx, exchangeStateKey{}, &exchangeState{})
	if err := e.storage.ValidateTokenExchangeRequest(withHolder, fakeExchangeRequest{client: xActor, actorToken: "a.b.c"}); err == nil {
		t.Error("actor token accepted")
	}
	if got := e.exchangeDenials(); !slices.Contains(got, "actor_token") {
		t.Errorf("denials %v, want actor_token", got)
	}
	// A holder whose validation did not succeed.
	empty := context.WithValue(ctx, exchangeStateKey{}, &exchangeState{})
	if _, _, err := e.storage.CreateAccessToken(empty, req); err == nil {
		t.Error("CreateAccessToken minted with an empty holder")
	}
	if _, err := e.storage.GetPrivateClaimsFromTokenExchangeRequest(empty, req); err == nil {
		t.Error("claims built with an empty holder")
	}

	// A decision for one request does not cover another.
	st := &exchangeState{grant: &exchangeGrant{
		actor:    &oidcClient{app: &resolver.AppConfig{ClientID: xActor}},
		target:   &grantedResource{ID: rsOtherID, Identifier: rsOther},
		subject:  accessToken{ID: "j", Subject: strconv.FormatInt(rsUserID, 10)},
		lifetime: time.Minute,
	}}
	ctx = context.WithValue(ctx, exchangeStateKey{}, st)
	for name, r := range map[string]fakeExchangeRequest{
		"other client":   {client: "someone", subject: req.subject, audience: req.audience},
		"other subject":  {client: xActor, subject: "1", audience: req.audience},
		"other audience": {client: xActor, subject: req.subject, audience: []string{rsGateway}},
		"two audiences":  {client: xActor, subject: req.subject, audience: []string{rsOther, rsGateway}},
	} {
		if _, _, err := e.storage.CreateAccessToken(ctx, r); err == nil {
			t.Errorf("%s: token minted against another request's decision", name)
		}
	}
	if _, _, err := e.storage.CreateAccessToken(ctx, req); err != nil {
		t.Errorf("matching request refused: %v", err)
	}
}

// The HTTP screen in front of zitadel, on its own.
func TestUnparsableExchange(t *testing.T) {
	cases := []struct {
		form url.Values
		bad  bool
	}{
		{url.Values{"subject_token_type": {string(oidc.AccessTokenType)}, "subject_token": {"a.b.c"}}, false},
		{url.Values{"subject_token_type": {string(oidc.AccessTokenType)}, "subject_token": {"opaque"}}, true},
		{url.Values{"subject_token_type": {string(oidc.AccessTokenType)}, "subject_token": {"a.b.c.d"}}, true},
		{url.Values{"subject_token_type": {string(oidc.AccessTokenType)}, "subject_token": {"a.b.c"}, "actor_token": {"a.b.c"}}, true},
		{url.Values{"subject_token_type": {string(oidc.AccessTokenType)}, "subject_token": {"a.b.c"}, "actor_token_type": {"x"}}, true},
		{url.Values{"subject_token_type": {string(oidc.AccessTokenType)}, "subject_token": {"a.b.c", "opaque"}}, true},
		{url.Values{"subject_token_type": {string(oidc.AccessTokenType), string(oidc.RefreshTokenType)}, "subject_token": {"a.b.c"}}, true},
		{url.Values{"grant_type": {xGrantType, xGrantType}, "subject_token_type": {string(oidc.AccessTokenType)}, "subject_token": {"a.b.c"}}, true},
		// Other types are parsed safely by zitadel and refused by Validate.
		{url.Values{"subject_token_type": {string(oidc.RefreshTokenType)}, "subject_token": {"opaque"}}, false},
	}
	for i, c := range cases {
		if got := unparsableExchange(c.form) != ""; got != c.bad {
			t.Errorf("case %d: refused=%v, want %v", i, got, c.bad)
		}
	}
}

// A malformed exchange body is refused whole, even when the pairs that do
// parse would make a valid request.
func TestTokenExchange_MalformedRefusedWhole(t *testing.T) {
	e := newExchangeEnv(t)
	jwt := userTokens(t, e)["access_token"].(string)
	body := exchangeForm(jwt)
	body.Set("grant_type", xGrantType)
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+rsMountPrefix+"/token", strings.NewReader(body.Encode()+"&junk=%zz"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(xActor, xSecret)
	resp, err := rsHTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	if resp.StatusCode != http.StatusBadRequest || m["error_description"] != "malformed request" {
		t.Errorf("status %d body %v", resp.StatusCode, m)
	}
	// Without the junk pair the same request succeeds.
	if status, b := e.tokenExchange(xActor, xSecret, exchangeForm(jwt)); status != http.StatusOK {
		t.Errorf("control = %d %v", status, b)
	}
}

// The screen sees a subject token sent in the query string too, as op does.
func TestTokenExchange_ScreenReadsQuery(t *testing.T) {
	e := newExchangeEnv(t)
	code := e.login(rsLegacy, nil)
	status, tokens := e.exchange(rsLegacy, code, nil)
	if status != http.StatusOK {
		t.Fatalf("legacy login = %d %v", status, tokens)
	}
	q := url.Values{"subject_token": {tokens["access_token"].(string)}, "subject_token_type": {string(oidc.AccessTokenType)}}
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+rsMountPrefix+"/token?"+q.Encode(),
		strings.NewReader(url.Values{"grant_type": {xGrantType}, "audience": {rsOther}}.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(xActor, xSecret)
	resp, err := rsHTTP.Do(req)
	if err != nil {
		t.Fatalf("request failed (handler crashed?): %v", err)
	}
	defer resp.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid_request" {
		t.Errorf("status %d body %v", resp.StatusCode, body)
	}
}

// The screen must read the form exactly as zitadel does — r.Form, body before
// query, grant_type by first value, other fields by last value — or a request
// shaped to be read differently reaches the parser it guards.
func TestTokenExchange_ScreenMatchesParser(t *testing.T) {
	e := newExchangeEnv(t)
	code := e.login(rsLegacy, nil)
	status, tokens := e.exchange(rsLegacy, code, nil)
	if status != http.StatusOK {
		t.Fatalf("legacy login = %d %v", status, tokens)
	}
	opaque := tokens["access_token"].(string)
	jwt := userTokens(t, e)["access_token"].(string)
	at := string(oidc.AccessTokenType)
	gt := url.QueryEscape(xGrantType)
	cases := map[string]struct {
		query, body, ctype string
	}{
		"duplicate subject in body": {"", "grant_type=" + gt + "&subject_token_type=" + url.QueryEscape(at) + "&audience=" + url.QueryEscape(rsOther) +
			"&subject_token=" + url.QueryEscape(jwt) + "&subject_token=" + url.QueryEscape(opaque), ""},
		"subject in body and query": {"subject_token=" + url.QueryEscape(opaque), "grant_type=" + gt + "&subject_token_type=" + url.QueryEscape(at) + "&audience=" + url.QueryEscape(rsOther) +
			"&subject_token=" + url.QueryEscape(jwt), ""},
		"grant type split": {"grant_type=authorization_code", "grant_type=" + gt + "&subject_token_type=" + url.QueryEscape(at) + "&audience=" + url.QueryEscape(rsOther) +
			"&subject_token=" + url.QueryEscape(opaque), ""},
		"malformed pair": {"", "grant_type=" + gt + "&subject_token_type=" + url.QueryEscape(at) + "&audience=" + url.QueryEscape(rsOther) +
			"&subject_token=" + url.QueryEscape(opaque) + "&junk=%zz", ""},
		"multipart": {"", "--b\r\nContent-Disposition: form-data; name=\"grant_type\"\r\n\r\n" + xGrantType +
			"\r\n--b\r\nContent-Disposition: form-data; name=\"subject_token_type\"\r\n\r\n" + at +
			"\r\n--b\r\nContent-Disposition: form-data; name=\"audience\"\r\n\r\n" + rsOther +
			"\r\n--b\r\nContent-Disposition: form-data; name=\"subject_token\"\r\n\r\n" + opaque + "\r\n--b--\r\n", "multipart/form-data; boundary=b"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			u := e.srv.URL + rsMountPrefix + "/token"
			if c.query != "" {
				u += "?" + c.query
			}
			req, err := http.NewRequest(http.MethodPost, u, strings.NewReader(c.body))
			if err != nil {
				t.Fatal(err)
			}
			ct := c.ctype
			if ct == "" {
				ct = "application/x-www-form-urlencoded"
			}
			req.Header.Set("Content-Type", ct)
			req.SetBasicAuth(xActor, xSecret)
			resp, err := rsHTTP.Do(req)
			if err != nil {
				t.Fatalf("request failed (handler crashed?): %v", err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("status %d, want 400", resp.StatusCode)
			}
		})
	}
}

// Scope names are unique per tenant, so a subject scope reaches the target
// only through the actor's exchange_scope_map, and only while both resources
// still declare their side of it.
func TestTokenExchange_ScopeMap(t *testing.T) {
	gwBoth := map[string][]string{"gw:read": {"up:read", "up:write"}, "gw:only": {"up:write"}}
	cases := []struct {
		name   string
		login  string // subject token scopes; default holds gw:read and gw:only
		over   map[string]any
		change func(rows []resolver.ResourceServer) // registry after login
		ask    string
		want   []string
	}{
		{name: "mapped", want: []string{"up:read"}},
		{name: "no map", over: map[string]any{"exchange_scope_map": nil}},
		{name: "empty map", over: map[string]any{"exchange_scope_map": map[string][]string{}}},
		{name: "mapped scope not held", login: "openid groups gw:only"},
		{name: "fan out and dedupe", over: map[string]any{"exchange_scope_map": gwBoth}, want: []string{"up:read", "up:write"}},
		{name: "narrowed by request", over: map[string]any{"exchange_scope_map": gwBoth}, ask: "up:write", want: []string{"up:write"}},
		{name: "target withdrew the scope", change: func(rows []resolver.ResourceServer) { rows[1].Scopes = []string{"up:write"} }},
		{name: "subject resource withdrew the scope", change: func(rows []resolver.ResourceServer) { rows[0].Scopes = []string{"gw:only"} }},
		{name: "value not a target scope", over: map[string]any{"exchange_scope_map": map[string][]string{"gw:read": {"gw:only"}}}},
		{name: "identity scope as key", over: map[string]any{"exchange_scope_map": map[string][]string{"groups": {"up:read"}}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newExchangeEnv(t)
			if c.over != nil {
				e.apps.setConfig(t, xActor, actorConfig(c.over))
			}
			login := c.login
			if login == "" {
				login = "openid groups offline_access gw:read gw:only"
			}
			code := e.login(rsMCPClient, withScope(login, rsGateway))
			status, user := e.exchange(rsMCPClient, code, nil)
			if status != http.StatusOK {
				t.Fatalf("login token = %d %v", status, user)
			}
			if c.change != nil {
				e.registry.set(c.change)
			}
			form := exchangeForm(user["access_token"].(string))
			if c.ask != "" {
				form.Set("scope", c.ask)
			}
			status, body := e.tokenExchange(xActor, xSecret, form)
			if status != http.StatusOK {
				t.Fatalf("exchange = %d %v", status, body)
			}
			if got := responseScopes(body); !slices.Equal(got, c.want) {
				t.Errorf("response scope = %v, want %v", got, c.want)
			}
			at := jwtClaims(t, body["access_token"].(string))
			claim, has := at["scope"]
			switch {
			case len(c.want) == 0 && has:
				t.Errorf("scope claim = %v, want none", claim)
			case len(c.want) > 0 && claim != strings.Join(c.want, " "):
				t.Errorf("scope claim = %v, want %q", claim, strings.Join(c.want, " "))
			}
		})
	}
}

// A resource parameter naming the audience in another case is the same target.
func TestTokenExchange_ResourceCaseInsensitive(t *testing.T) {
	e := newExchangeEnv(t)
	form := exchangeForm(userTokens(t, e)["access_token"].(string))
	form.Set("resource", "HTTPS://Other.Example.COM")
	status, body := e.tokenExchange(xActor, xSecret, form)
	if status != http.StatusOK {
		t.Fatalf("exchange = %d %v", status, body)
	}
	if aud := audOf(jwtClaims(t, body["access_token"].(string))); len(aud) != 1 || aud[0] != rsOther {
		t.Fatalf("aud = %v, want [%s]", aud, rsOther)
	}
}
