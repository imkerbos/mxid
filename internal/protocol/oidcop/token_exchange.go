package oidcop

// RFC 8693 token exchange, for one case: a client trusted to act for users (an
// MCP gateway) trades a user's access token, bound to the gateway's own
// resource, for a short-lived token bound to an upstream resource, so the
// upstream sees the user instead of a shared service account.
//
// zitadel authenticates the client (client_secret_basic only: its exchange
// handler reads no other credential), parses the subject token and then hands
// the request to the TokenExchangeStorage methods below. Its defaults are far
// wider than this case: it accepts refresh tokens, id_tokens and opaque tokens
// as subject, never looks at the subject token's audience, and would issue
// refresh tokens and id_tokens. Everything not needed is refused here.
//
// zitadel's request object cannot carry our state, and the token is built
// across several calls (validate → store → claims). The decision is taken
// once, in ValidateTokenExchangeRequest, and passed on through a holder the
// HTTP wrapper puts on the request context; the later steps refuse when it is
// missing rather than decide again on their own.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/imkerbos/mxid/pkg/event"
	"github.com/imkerbos/mxid/pkg/resourceid"
)

var _ op.TokenExchangeStorage = (*Storage)(nil)

// exchangedIdentityClaims are the private claims an exchanged token keeps.
var exchangedIdentityClaims = []string{"token_use", "groups", "preferred_username", "tenant_code"}

// exchangeGrant is the outcome of a validated exchange.
type exchangeGrant struct {
	actor    *oidcClient
	target   *grantedResource
	subject  accessToken // the stored record of the presented token
	scopes   []string    // resource scopes granted, all declared by target
	lifetime time.Duration
}

type exchangeStateKey struct{}

type exchangeState struct{ grant *exchangeGrant }

// withTokenExchangeState gives every /token request a holder for the
// exchange decision, and turns away exchange requests zitadel cannot parse
// safely before it tries.
//
// The screen reads the form through the same calls zitadel makes, so the
// values it checks are the values zitadel will use: r.FormValue for
// grant_type (op.Exchange: first value of r.Form, body before query,
// multipart included) and r.Form for the rest. Any request that could be
// read two ways — a field given twice, a body that does not parse — is
// refused rather than guessed at.
func withTokenExchangeState(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/token" {
			next.ServeHTTP(w, r)
			return
		}
		// Parse first and keep the error: FormValue, which zitadel uses,
		// swallows it and caches what it could read.
		perr := r.ParseForm()
		if r.FormValue("grant_type") == string(oidc.GrantTypeTokenExchange) {
			if perr != nil {
				writeProtocolError(w, http.StatusBadRequest, "invalid_request", "malformed request")
				return
			}
			if desc := unparsableExchange(r.Form); desc != "" {
				writeProtocolError(w, http.StatusBadRequest, "invalid_request", desc)
				return
			}
		}
		r = r.WithContext(context.WithValue(r.Context(), exchangeStateKey{}, &exchangeState{}))
		next.ServeHTTP(w, r)
	})
}

func exchangeStateFrom(ctx context.Context) *exchangeState {
	st, _ := ctx.Value(exchangeStateKey{}).(*exchangeState)
	return st
}

// exchangeTokenFields are read by zitadel's exchange parser.
var exchangeTokenFields = []string{"grant_type", "subject_token", "subject_token_type", "actor_token", "actor_token_type"}

// unparsableExchange screens what zitadel would crash on. Given an opaque
// access token of ours as subject_token or actor_token, it decrypts it into
// an id with no claims and then dereferences those claims (v3.47.9,
// GetTokenIDAndSubjectFromToken) — before any check of ours runs. Only JWT
// access tokens are exchanged, and actor tokens are not supported at all, so
// both are refused here on their shape.
func unparsableExchange(form url.Values) string {
	for _, k := range exchangeTokenFields {
		if len(form[k]) > 1 {
			return k + " given more than once"
		}
	}
	if len(form["actor_token"]) > 0 || len(form["actor_token_type"]) > 0 {
		return "actor_token is not supported"
	}
	if form.Get("subject_token_type") == string(oidc.AccessTokenType) {
		if tok := form.Get("subject_token"); strings.Count(tok, ".") != 2 {
			return "subject_token is invalid"
		}
	}
	return ""
}

// grantFor returns the decision ValidateTokenExchangeRequest stored for this
// request, or an error when there is none.
func grantFor(ctx context.Context, req op.TokenExchangeRequest) (*exchangeGrant, error) {
	st := exchangeStateFrom(ctx)
	if st == nil || st.grant == nil {
		return nil, fmt.Errorf("token exchange was not validated")
	}
	g := st.grant
	if req.GetClientID() != g.actor.app.ClientID || req.GetSubject() != g.subject.Subject {
		return nil, fmt.Errorf("token exchange request changed after validation")
	}
	return g, nil
}

// ValidateTokenExchangeRequest decides the exchange. Every refusal is audited
// with its reason; the client sees a generic description.
func (s *Storage) ValidateTokenExchangeRequest(ctx context.Context, req op.TokenExchangeRequest) error {
	st := exchangeStateFrom(ctx)
	if st == nil {
		return oidc.ErrServerError().WithDescription("token exchange unavailable")
	}
	st.grant = nil

	actor := s.resourceClient(ctx, req.GetClientID())
	if actor == nil {
		return oidc.ErrInvalidClient()
	}
	deny := func(reason, userID, resource string, err *oidc.Error) error {
		s.denyExchange(ctx, actor, reason, userID, resource, req.GetExchangeSubjectTokenIDOrToken())
		return err
	}
	badSubject := oidc.ErrInvalidRequest().WithDescription("subject_token is invalid")

	if !actor.exchangeEnabled() {
		return deny("not_enabled", "", "", oidc.ErrUnauthorizedClient().WithDescription("client is not allowed to exchange tokens"))
	}
	// An opaque token for a resource cannot be validated by it (introspection
	// answers only a client named in aud).
	if actor.AccessTokenType() != op.AccessTokenTypeJWT {
		return deny("not_jwt", "", "", oidc.ErrUnauthorizedClient().WithDescription("client is not allowed to exchange tokens"))
	}
	// The actor is the authenticated client; a separate actor token would let
	// it claim to act as someone else.
	if req.GetExchangeActorTokenIDOrToken() != "" || req.GetExchangeActorTokenType() != "" {
		return deny("actor_token", "", "", oidc.ErrInvalidRequest().WithDescription("actor_token is not supported"))
	}
	switch req.GetRequestedTokenType() {
	case "", oidc.AccessTokenType:
		req.SetRequestedTokenType(oidc.AccessTokenType)
	default:
		return deny("requested_token_type", "", "", oidc.ErrInvalidRequest().WithDescription("only access tokens can be requested"))
	}

	// Subject: an access token in JWT form that we issued and still hold.
	// zitadel verified signature, issuer and expiry; claims are nil for an
	// opaque token, and refresh and id tokens have another type.
	if req.GetExchangeSubjectTokenType() != oidc.AccessTokenType || req.GetExchangeSubjectTokenClaims() == nil {
		return deny("subject_token_type", "", "", badSubject)
	}
	var rec accessToken
	jti := req.GetExchangeSubjectTokenIDOrToken()
	ok, err := s.getJSON(ctx, kToken(jti), &rec)
	switch {
	case err != nil:
		return oidc.ErrServerError().WithParent(err)
	case !ok || jti == "":
		// Revoked, expired, or not ours.
		return deny("subject_token_unknown", "", "", badSubject)
	}
	userID := rec.Subject
	switch {
	case rec.Subject != req.GetExchangeSubject() || rec.ID != jti:
		return deny("subject_token_mismatch", userID, "", badSubject)
	case rec.Actor != "":
		// Exchanged tokens are not exchanged again.
		return deny("subject_token_exchanged", userID, "", badSubject)
	case rec.ResourceID == 0 || rec.Subject == rec.ClientID:
		// Not bound to a resource, or no user behind it (client_credentials).
		return deny("subject_token_unbound", userID, "", badSubject)
	}
	subjectScopes, reason := s.checkExchangeSubject(ctx, actor, &rec)
	if reason != "" {
		return deny(reason, userID, "", badSubject)
	}

	// Target: zitadel signs aud from the `audience` parameter, so the target
	// is named there; a `resource`, when also sent, must name the same one.
	aud := req.GetAudience()
	if len(aud) != 1 {
		return deny("target_count", userID, "", errInvalidTarget())
	}
	target := aud[0]
	for _, r := range append(slices.Clone(req.GetResourses()), resourceParamsFromContext(ctx)...) {
		if !resourceid.Equal(r, target) {
			return deny("target_mismatch", userID, target, errInvalidTarget())
		}
	}
	// Allowlist, registry, tenant, user state and the actor's access policy
	// (refusals audited as OIDCResourceDenied).
	res, err := s.checkResource(ctx, actor, target, 0, userID)
	if err != nil {
		return err
	}
	if res.ID == rec.ResourceID {
		return deny("target_is_subject", userID, target, errInvalidTarget())
	}
	// zitadel signs aud from the audience parameter as sent, so it has to be
	// the registered form: a case variant would mint a token whose aud the
	// resource server does not recognise.
	if target != res.Identifier {
		return deny("target_not_registered_form", userID, target, errInvalidTarget())
	}

	// Scopes: a subject scope the token holds and its resource still
	// declares becomes the target scopes the actor maps it to, kept only
	// while the target still declares them. Names are unique per tenant, so
	// without a mapping nothing carries over. Asking for more is refused, not
	// narrowed: the actor is configured, so a mismatch is a configuration
	// error to surface.
	var available []string
	for _, sc := range rec.Scopes {
		if !slices.Contains(subjectScopes, sc) {
			continue
		}
		for _, to := range actor.cfg.ExchangeScopeMap[sc] {
			if slices.Contains(res.Scopes, to) && !slices.Contains(available, to) {
				available = append(available, to)
			}
		}
	}
	scopes := available
	if requested := req.GetScopes(); len(requested) > 0 {
		scopes = make([]string, 0, len(requested))
		for _, sc := range requested {
			if !slices.Contains(available, sc) {
				return deny("scope_not_available", userID, target, oidc.ErrInvalidScope().WithDescription("a requested scope is not available"))
			}
			if !slices.Contains(scopes, sc) {
				scopes = append(scopes, sc)
			}
		}
	}

	lifetime, err := actor.resourceTokenLifetime()
	if err != nil {
		return deny("bad_lifetime", userID, target, errInvalidTarget())
	}
	// Never outlive the token presented; this is also the expiry check.
	lifetime = min(lifetime, s.cfg.AccessTokenLifetime, time.Until(rec.Expiration).Truncate(time.Second))
	if lifetime < time.Second {
		return deny("subject_token_expired", userID, target, badSubject)
	}

	req.SetCurrentScopes(scopes)
	st.grant = &exchangeGrant{actor: actor, target: res, subject: rec, scopes: scopes, lifetime: lifetime}
	return nil
}

// checkExchangeSubject re-checks what the subject token stands on: its
// resource is one the actor may exchange from and is still registered and
// enabled, the client it was issued to still exists and still holds that
// resource, and the user may still use that client. Returns a denial reason,
// or "" when it holds.
func (s *Storage) checkExchangeSubject(ctx context.Context, actor *oidcClient, rec *accessToken) ([]string, string) {
	if s.resources == nil {
		return nil, "not_configured"
	}
	if actor.app.TenantID == 0 {
		return nil, "shared_app"
	}
	allowed, err := actor.exchangeSubjectIDs()
	if err != nil {
		return nil, "bad_subject_allowlist"
	}
	if !slices.Contains(allowed, rec.ResourceID) {
		return nil, "subject_resource_not_allowed"
	}
	rows, err := s.resources.ResourceServersByIDs(ctx, []int64{rec.ResourceID})
	if err != nil {
		return nil, "lookup_failed"
	}
	if len(rows) != 1 || !rows[0].Enabled || rows[0].Identifier != rec.Resource || rows[0].TenantID != actor.app.TenantID {
		return nil, "subject_resource_unavailable"
	}
	origin := s.resourceClient(ctx, rec.ClientID)
	if origin == nil {
		return nil, "subject_client_unavailable"
	}
	ids, err := origin.resourceServerIDs()
	if err != nil || !slices.Contains(ids, rec.ResourceID) || origin.app.TenantID != actor.app.TenantID {
		return nil, "subject_client_not_allowed"
	}
	// The subject resource's scopes as declared now: one withdrawn since the
	// token was issued no longer maps to anything.
	return rows[0].Scopes, s.checkResourceUser(ctx, origin, rec.Subject)
}

// CreateTokenExchangeRequest has nothing to persist: the exchanged token is
// stored by CreateAccessToken. It only confirms the decision exists.
func (s *Storage) CreateTokenExchangeRequest(ctx context.Context, req op.TokenExchangeRequest) error {
	_, err := grantFor(ctx, req)
	return err
}

// createExchangedToken stores the access token of a validated exchange.
func (s *Storage) createExchangedToken(ctx context.Context, req op.TokenExchangeRequest) (string, time.Time, error) {
	g, err := grantFor(ctx, req)
	if err != nil {
		return "", time.Time{}, err
	}
	// The JWT's aud comes from the request, not from this record: they must
	// agree, which ValidateTokenExchangeRequest made sure of.
	if aud := req.GetAudience(); len(aud) != 1 || aud[0] != g.target.Identifier {
		return "", time.Time{}, fmt.Errorf("token exchange audience changed after validation")
	}
	actorID := g.actor.app.ClientID
	tok, err := s.storeAccessToken(ctx, actorID, "", g.subject.Subject, []string{g.target.Identifier}, g.scopes, g.target, g.lifetime,
		func(at *accessToken) {
			at.Actor = actorID
			at.SubjectTokenID = g.subject.ID
		})
	if err != nil {
		return "", time.Time{}, err
	}
	s.publishExchangeEvent(ctx, g, tok)
	return tok.ID, tok.Expiration, nil
}

// GetPrivateClaimsFromTokenExchangeRequest builds the exchanged token's
// claims: the user's identity claims as the actor app projects them, the
// granted resource scopes, and act naming the actor (RFC 8693 §4.1).
func (s *Storage) GetPrivateClaimsFromTokenExchangeRequest(ctx context.Context, req op.TokenExchangeRequest) (map[string]any, error) {
	g, err := grantFor(ctx, req)
	if err != nil {
		return nil, err
	}
	claimer, ok := s.claims.(accessTokenClaimer)
	if !ok {
		return nil, fmt.Errorf("access token claims unavailable")
	}
	// Identity claims follow the scopes the user granted the original token.
	all, err := claimer.AccessTokenClaims(ctx, g.subject.Subject, g.actor.app.ClientID, g.subject.Scopes)
	if err != nil {
		return nil, err
	}
	// Only who the user is travels upstream. The actor app's roles and
	// mapped claims describe the user in that app, not at the upstream, and
	// an upstream authorizing on them would grant what the gateway's own
	// configuration grants.
	out := make(map[string]any, len(exchangedIdentityClaims)+2)
	for _, k := range exchangedIdentityClaims {
		if v, ok := all[k]; ok {
			out[k] = v
		}
	}
	if claim := resourceScopeClaim(g.scopes, g.target.Scopes); claim != "" {
		out["scope"] = claim
	}
	out["act"] = map[string]any{"sub": g.actor.app.ClientID}
	return out, nil
}

// SetUserinfoFromTokenExchangeRequest serves id_tokens, which an exchange
// never issues.
func (s *Storage) SetUserinfoFromTokenExchangeRequest(context.Context, *oidc.UserInfo, op.TokenExchangeRequest) error {
	return oidc.ErrInvalidRequest().WithDescription("token exchange issues access tokens only")
}

func (s *Storage) publishExchangeEvent(ctx context.Context, g *exchangeGrant, at *accessToken) {
	if s.events == nil {
		return
	}
	payload := map[string]any{
		"client_id":         at.ClientID,
		"app_id":            g.actor.app.ID,
		"user_id":           at.Subject,
		"scope":             strings.Join(at.Scopes, " "),
		"resource":          at.Resource,
		"subject_client_id": g.subject.ClientID,
		"subject_token_id":  g.subject.ID,
	}
	if g.actor.app.TenantID != 0 {
		payload["tenant_id"] = g.actor.app.TenantID
	}
	s.events.Publish(ctx, event.Event{Type: event.OIDCTokenExchanged, Payload: payload})
}

// denyExchange audits a refused exchange. subjectTokenID is recorded only
// when it is a token id: for an opaque or foreign token zitadel hands over
// the token itself, which must not be logged.
func (s *Storage) denyExchange(ctx context.Context, actor *oidcClient, reason, userID, resource, subjectTokenID string) {
	if s.events == nil {
		return
	}
	payload := map[string]any{
		"client_id": actor.app.ClientID,
		"app_id":    actor.app.ID,
		"reason":    reason,
	}
	if actor.app.TenantID != 0 {
		payload["tenant_id"] = actor.app.TenantID
	}
	if userID != "" {
		payload["user_id"] = userID
		payload["subject_token_id"] = subjectTokenID
	}
	if resource != "" {
		if len(resource) > maxResourceIdentifierLen {
			resource = resource[:maxResourceIdentifierLen]
		}
		payload["resource"] = resource
	}
	s.events.Publish(ctx, event.Event{Type: event.OIDCTokenExchangeDenied, Payload: payload})
}
