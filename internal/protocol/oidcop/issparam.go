package oidcop

// RFC 9207: the issuer travels with every authorization response, success and
// error alike, so a client that talks to several authorization servers can
// tell which one answered before it spends the code (mix-up attacks). The MCP
// authorization spec asks servers for it.
//
// zitadel/oidc 3.55 has its own, opt-in (AuthorizationResponseIssConfiguration),
// left off here: it covers only op's responses, not the login bridge's
// declined-consent one, and with both on a fragment response would carry `iss`
// twice. So the parameter is added at the HTTP layer, inside op's
// router (an HttpInterceptor runs after op has put the issuer on the request
// context, so `iss` is byte-for-byte the discovery issuer — settings-derived,
// never Host / X-Forwarded-*).
//
// Discovery advertises authorization_response_iss_parameter_supported, and a
// client that sees it MUST reject a response without `iss`. Every path that
// answers to a redirect_uri therefore goes through here: op's /authorize and
// /authorize/callback, and the login bridge's declined-consent response.

import (
	"bytes"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// issuerParam is the RFC 9207 response parameter name.
const issuerParam = "iss"

// authResponseIssuer installs the parameter on op's authorization endpoints.
// provider is set once op.NewProvider returns, before any request is served:
// the interceptor has to be passed in as an option to the very constructor
// that produces the provider it needs.
type authResponseIssuer struct {
	provider op.OpenIDProvider
}

func (a *authResponseIssuer) interceptor(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorize := a.provider.AuthorizationEndpoint().Relative()
		if r.URL.Path != authorize && r.URL.Path != authorize+"/callback" {
			next.ServeHTTP(w, r)
			return
		}
		issuer := op.IssuerFromContext(r.Context())
		iw := &issuerRedirectWriter{ResponseWriter: w, issuer: issuer}
		if r.URL.Path != authorize && a.serveFormPost(iw, r, issuer) {
			return
		}
		next.ServeHTTP(iw, r)
	})
}

// serveFormPost answers a completed form_post code request itself and reports
// whether it did. op's form_post page renders a fixed set of fields and drops
// anything else, `iss` included. Everything other than that one success case
// is left to op, which repeats these lookups and produces its own errors —
// error responses are always redirects, which issuerRedirectWriter covers.
func (a *authResponseIssuer) serveFormPost(w http.ResponseWriter, r *http.Request, issuer string) bool {
	id, err := op.ParseAuthorizeCallbackRequest(r)
	if err != nil {
		return false
	}
	ctx := r.Context()
	storage := a.provider.Storage()
	authReq, err := storage.AuthRequestByID(ctx, id)
	if err != nil || authReq.GetResponseMode() != oidc.ResponseModeFormPost ||
		!authReq.Done() || authReq.GetResponseType() != oidc.ResponseTypeCode {
		return false
	}
	if _, err := storage.GetClientByClientID(ctx, authReq.GetClientID()); err != nil {
		return false
	}
	resp, err := op.BuildAuthResponseCodeResponsePayload(ctx, authReq, a.provider)
	if err != nil {
		op.AuthRequestError(w, r, authReq, err, a.provider)
		return true
	}
	if err := writeFormPost(w, authReq.GetRedirectURI(), resp, issuer); err != nil {
		op.AuthRequestError(w, r, authReq, oidc.ErrServerError().WithParent(err), a.provider)
	}
	return true
}

// formPostTmpl mirrors op's form_post page, with iss added. html/template
// escapes every value, and filters a non-http(s) action the same way op's
// page does.
var formPostTmpl = template.Must(template.New("form_post").Parse(`<!doctype html>
<html>
<head><meta charset="UTF-8" /></head>
<body onload="javascript:document.forms[0].submit()">
<form method="post" action="{{ .RedirectURI }}">
{{with .State}}<input type="hidden" name="state" value="{{ . }}"/>{{end}}
<input type="hidden" name="code" value="{{ .Code }}" />
<input type="hidden" name="iss" value="{{ .Issuer }}" />
</form>
</body>
</html>
`))

func writeFormPost(w http.ResponseWriter, redirectURI string, resp *op.CodeResponseType, issuer string) error {
	var buf bytes.Buffer
	if err := formPostTmpl.Execute(&buf, struct {
		RedirectURI, State, Code, Issuer string
	}{redirectURI, resp.State, resp.Code, issuer}); err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, err := buf.WriteTo(w)
	return err
}

// issuerRedirectWriter adds `iss` to an authorization response redirect as the
// header is written. Only a redirect carrying `code` or `error` is one: op's
// redirect to the login page carries neither and passes untouched.
type issuerRedirectWriter struct {
	http.ResponseWriter
	issuer      string
	wroteHeader bool
}

func (w *issuerRedirectWriter) WriteHeader(status int) {
	if !w.wroteHeader {
		w.wroteHeader = true
		if status >= 300 && status < 400 {
			if loc := w.Header().Get("Location"); loc != "" {
				w.Header().Set("Location", withIssuerParam(loc, w.issuer))
			}
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *issuerRedirectWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

func (w *issuerRedirectWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// withIssuerParam puts iss next to the response parameters, in the fragment or
// the query, wherever op put them.
//
// The fragment is appended to rather than re-encoded. op builds it by
// assigning url.Values.Encode() to url.URL.Fragment, which String() escapes a
// second time, so op's own fragment values arrive double-encoded; appending
// leaves them exactly as they were and gives iss the single encoding a client
// decodes back to the issuer.
func withIssuerParam(location, issuer string) string {
	if issuer == "" {
		return location
	}
	base, frag, hasFrag := strings.Cut(location, "#")
	if hasFrag {
		if vals, err := url.ParseQuery(frag); err == nil && isAuthResponse(vals) {
			return location + "&" + issuerParam + "=" + url.QueryEscape(issuer)
		}
		return location
	}
	u, err := url.Parse(base)
	if err != nil {
		return location
	}
	q := u.Query()
	if !isAuthResponse(q) {
		return location
	}
	q.Set(issuerParam, issuer)
	u.RawQuery = q.Encode()
	return u.String()
}

func isAuthResponse(v url.Values) bool { return v.Has("code") || v.Has("error") }
