package oidcop

// Where a logout lands when it has no registered address to go to. op's own
// default is one string fixed at construction, while the portal's address is a
// setting an administrator changes at runtime, so the default is supplied per
// request here, inside op's router. Which addresses are registered, what is an
// error and what gets terminated all stay op's decision.

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/zitadel/oidc/v3/pkg/op"
)

// PortalHome returns the portal's address, or false when there is none.
type PortalHome func(ctx context.Context) (string, bool)

// endSessionLanding wraps op's end-session endpoint. provider is set once
// op.NewProvider returns, like authResponseIssuer's.
type endSessionLanding struct {
	portalHome PortalHome
	provider   op.OpenIDProvider
}

// landingEnder is the provider with its default landing replaced.
type landingEnder struct {
	op.OpenIDProvider
	home string
}

func (l landingEnder) DefaultLogoutRedirectURI() string { return l.home }

func (e *endSessionLanding) interceptor(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if e.portalHome == nil || r.URL.Path != e.provider.EndSessionEndpoint().Relative() {
			next.ServeHTTP(w, r)
			return
		}
		home, ok := e.portalHome(r.Context())
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		ender := landingEnder{OpenIDProvider: e.provider, home: home}
		if clientID, bad := unregisteredLogoutAddress(r, ender); bad {
			// The person who clicked sign out can do nothing with op's JSON
			// error. The request is still invalid: nothing is terminated, and
			// the address it named is not used.
			slog.WarnContext(r.Context(), "oidc end-session: post_logout_redirect_uri is not registered", "client_id", clientID)
			http.Redirect(w, r, home, http.StatusFound)
			return
		}
		op.EndSession(w, r, ender)
	})
}

// unregisteredLogoutAddress reports whether the request's only fault is a
// post_logout_redirect_uri its client has not registered: refused as sent,
// accepted without that one parameter.
func unregisteredLogoutAddress(r *http.Request, ender op.SessionEnder) (clientID string, bad bool) {
	req, err := op.ParseEndSessionRequest(r, ender.Decoder())
	if err != nil || req.PostLogoutRedirectURI == "" {
		return "", false
	}
	// op writes to the request it validates.
	without := *req
	without.PostLogoutRedirectURI = ""
	if _, err := op.ValidateEndSessionRequest(r.Context(), req, ender); err == nil {
		return "", false
	}
	session, err := op.ValidateEndSessionRequest(r.Context(), &without, ender)
	if err != nil {
		return "", false
	}
	return session.ClientID, true
}
