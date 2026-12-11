package oidcop

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

// authServerMetadataPath is the RFC 8414 well-known suffix. op serves only the
// OIDC one (oidc.DiscoveryEndpoint); both name the same document here, since
// every OIDC discovery member is also a valid authorization-server member.
const authServerMetadataPath = "/.well-known/oauth-authorization-server"

// withAuthServerMetadataAlias serves the discovery document at
// <issuer>/.well-known/oauth-authorization-server too — the path-appending
// form older OAuth clients probe. It rewrites before filterDiscoveryResponse
// runs, so the alias is filtered exactly like the canonical path.
func withAuthServerMetadataAlias(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != authServerMetadataPath {
			next.ServeHTTP(w, r)
			return
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path = oidc.DiscoveryEndpoint
		r2.URL.RawPath = ""
		next.ServeHTTP(w, r2)
	})
}

// MountWellKnown serves the discovery document at the path-insertion URLs of
// RFC 8414 §3.1 and OpenID Connect Discovery §4 for an issuer with a path:
//
//	/.well-known/oauth-authorization-server<issuerPath>
//	/.well-known/openid-configuration<issuerPath>
//
// The issuer carries a path (/protocol/oidc), so these are the first URLs an
// RFC 8414 client — MCP clients among them — tries. They live at the host
// root, outside the /protocol group, so they get their own registration on
// root. Each one is rewritten to the canonical discovery path and handed to
// the same chain Mount builds: the issuer still comes from the provider's
// issuer resolver (settings), never from Host, and implicit-flow values are
// still filtered.
//
// Only these two exact paths are claimed. The bare /.well-known/openid-configuration
// is left to NoRoute: it would describe an issuer without a path, which is not
// this one (RFC 8414 §3.3 requires the issuer to match the URL it came from).
//
// mw run ahead of the handler (the protocol CORS middleware, which also
// answers preflights). The global CORS middleware must skip these paths, or
// two allow-lists answer for one response.
func MountWellKnown(root gin.IRoutes, issuerPath string, provider http.Handler, mw ...gin.HandlerFunc) {
	chain := mountedChain(issuerPath, provider)
	target := issuerPath + oidc.DiscoveryEndpoint
	serve := func(c *gin.Context) {
		r := c.Request.Clone(c.Request.Context())
		r.URL.Path = target
		r.URL.RawPath = ""
		chain.ServeHTTP(c.Writer, r)
	}
	preflight := func(c *gin.Context) {
		//response:ok a preflight without Origin (or one CORS did not answer) carries no body
		c.AbortWithStatus(http.StatusNoContent)
	}
	for _, prefix := range []string{authServerMetadataPath, oidc.DiscoveryEndpoint} {
		path := prefix + issuerPath
		root.GET(path, withHandlers(mw, serve)...)
		root.OPTIONS(path, withHandlers(mw, preflight)...)
	}
}

// withHandlers copies mw before appending, so registrations never share a
// backing array.
func withHandlers(mw []gin.HandlerFunc, last gin.HandlerFunc) []gin.HandlerFunc {
	out := make([]gin.HandlerFunc, 0, len(mw)+1)
	out = append(out, mw...)
	return append(out, last)
}
