// Package logoutconfirm decides whether a CAS or SAML sign-out may end the
// user's protocol SSO session at once, or has to be confirmed by the user first.
//
// Both endpoints are plain links, and the session cookie is SameSite=Lax, so it
// comes along when any site navigates the browser there. The cookie therefore
// does not show that the user, or an app the user is signed in to, asked for
// the sign-out. What does is who the browser says started the request: the
// Sec-Fetch-* and Referer headers, which a page cannot forge.
package logoutconfirm

import (
	"context"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/imkerbos/mxid/internal/protocol/resolver"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/response"
	"github.com/imkerbos/mxid/pkg/saferedirect"
	"github.com/imkerbos/mxid/pkg/ssoflow"
)

// tokenField is the form field carrying the confirmation token.
const tokenField = "confirm_token"

// Decision is what the endpoint does next.
type Decision int

const (
	// Answered: the response is written, the confirmation page or an error. The
	// caller must stop. It is the zero value so that a forgotten case signs
	// nobody out.
	Answered Decision = iota
	// End the session, then go on to the landing.
	End
	// NoSession: an untrusted request with no session to end. The caller goes
	// on to the landing and must not touch the session store or the cookie.
	NoSession
)

// Gate holds what the decision and the page need.
type Gate struct {
	Sessions resolver.SessionResolver
	Tokens   *ssoflow.LogoutConfirmStore
	// ProductName names the product on the page; nil or empty falls back to
	// "MXID".
	ProductName func(context.Context) string
	Logger      *zap.Logger
}

// Request is one sign-out call.
type Request struct {
	// Authenticated: the message itself proved who sent it (a signed SAML
	// LogoutRequest). It needs neither the browser's word nor the user's.
	Authenticated bool
	// AppURLs returns the app's registered URLs; a page on one of their origins
	// may sign the user out. Called only when it matters.
	AppURLs func() []string
	// Home is where Cancel leads; empty leaves the link out.
	Home string
	// Fields are the call's own parameters, repeated by the confirmation form.
	// Empty values are left out.
	Fields []Field
}

// Field is a form field.
type Field struct{ Name, Value string }

// Check decides on one call. sid is the protocol session cookie's value.
func (g Gate) Check(c *gin.Context, sid string, req Request) Decision {
	if req.Authenticated {
		return End
	}
	ctx := c.Request.Context()
	// A submitted confirmation stands or falls with its token, even from this
	// very origin: otherwise a stale page would work as well as a fresh one.
	if token, sent := c.GetPostForm(tokenField); sent {
		if site := c.GetHeader("Sec-Fetch-Site"); site == "" || site == "same-origin" {
			ok, err := g.consume(ctx, sid, token)
			if err != nil {
				return g.unavailable(c, err)
			}
			if ok {
				return End
			}
		}
	} else if trustedInitiator(c.Request, req.AppURLs) {
		return End
	}

	if sid == "" {
		return NoSession
	}
	sess, err := g.Sessions.GetProtocolSSOSession(ctx, sid)
	if err != nil {
		return g.unavailable(c, err)
	}
	if sess == nil {
		return NoSession
	}
	token, err := g.issue(ctx, sid)
	if err != nil {
		return g.unavailable(c, err)
	}
	g.render(c, req, token)
	return Answered
}

func (g Gate) consume(ctx context.Context, sid, token string) (bool, error) {
	if g.Tokens == nil {
		return false, errNoTokenStore
	}
	return g.Tokens.Consume(ctx, sid, token)
}

func (g Gate) issue(ctx context.Context, sid string) (string, error) {
	if g.Tokens == nil {
		return "", errNoTokenStore
	}
	return g.Tokens.Issue(ctx, sid)
}

func (g Gate) unavailable(c *gin.Context, err error) Decision {
	g.logger().Error("logout confirmation unavailable, session kept",
		zap.String("app_code", c.Param("app_code")), zap.Error(err))
	response.Error(c, http.StatusServiceUnavailable, errcode.NumDependencyDown, "service temporarily unavailable", "")
	return Answered
}

func (g Gate) logger() *zap.Logger {
	if g.Logger == nil {
		return zap.NewNop()
	}
	return g.Logger
}

// trustedInitiator reports whether the browser vouches that the user, a page of
// this site or a page of the app started the request.
//
// Without Sec-Fetch-* there is no such word and the answer is no: a browser too
// old to send them, or one on a plain-HTTP deployment, costs the user a click,
// while a non-browser caller has no session here to end.
func trustedInitiator(r *http.Request, appURLs func() []string) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "none", "same-origin", "same-site":
		return true
	case "cross-site":
	default:
		return false
	}
	// From another site only a navigation the user sees, not an image, a frame
	// or a script's request.
	if r.Header.Get("Sec-Fetch-Mode") != "navigate" || r.Header.Get("Sec-Fetch-Dest") != "document" {
		return false
	}
	from := r.Header.Get("Referer")
	if from == "" {
		from = r.Header.Get("Origin")
	}
	// The validator below also accepts a path, which would name no origin.
	if from == "" || strings.HasPrefix(from, "/") || appURLs == nil {
		return false
	}
	_, err := saferedirect.ValidateRelativeOrOrigin(from, appURLs())
	return err == nil
}
