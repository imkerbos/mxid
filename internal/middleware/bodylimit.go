package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/response"
)

// BodyLimitConfig caps request bodies. Routes maps "METHOD /full/:path" (the
// gin route pattern, as c.FullPath() reports it) to a cap that replaces
// Default for that route only.
type BodyLimitConfig struct {
	Default int64
	Routes  map[string]int64
}

// BodyLimit bounds every request body. ReadTimeout alone does not: a client
// that streams steadily stays inside it while the binder buffers the whole
// body in memory, and most of the surface (login, consent, protocol POSTs)
// is reachable without a session.
//
// It must be installed on the engine, not a group: engine middleware runs
// after routing, so FullPath is the matched pattern, and the cap then covers
// every route including NoRoute.
//
// A declared Content-Length over the cap is refused up front with 413. A
// chunked body is cut off by MaxBytesReader at the cap, so the handler's
// read fails and it answers with its own bind error.
func BodyLimit(cfg BodyLimitConfig) gin.HandlerFunc {
	return func(c *gin.Context) {
		limit := cfg.Default
		if v, ok := cfg.Routes[c.Request.Method+" "+c.FullPath()]; ok {
			limit = v
		}
		if c.Request.ContentLength > limit {
			response.Error(c, http.StatusRequestEntityTooLarge, errcode.NumBodyTooLarge, "request body too large", "")
			c.Abort()
			return
		}
		if c.Request.Body != nil && c.Request.Body != http.NoBody {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit)
		}
		c.Next()
	}
}
