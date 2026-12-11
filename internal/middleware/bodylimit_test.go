package middleware

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/pkg/errcode"
)

// bodyLimitRouter echoes how many body bytes the handler managed to read, or
// "maxbytes" when the read hit the cap.
func bodyLimitRouter(cfg BodyLimitConfig) (*gin.Engine, *int) {
	gin.SetMode(gin.TestMode)
	reached := 0
	r := gin.New()
	r.Use(BodyLimit(cfg))
	read := func(c *gin.Context) {
		reached++
		b, err := io.ReadAll(c.Request.Body)
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			c.String(http.StatusBadRequest, "maxbytes")
			return
		}
		c.String(http.StatusOK, "%d", len(b))
	}
	r.PUT("/users/:id", read)
	r.POST("/users/:id", read)
	r.POST("/login", read)
	r.NoRoute(read)
	return r, &reached
}

func serveBody(r http.Handler, method, path string, n int, chunked bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(strings.Repeat("a", n)))
	if chunked {
		req.ContentLength = -1 // what a Transfer-Encoding: chunked request looks like server-side
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestBodyLimit(t *testing.T) {
	cfg := BodyLimitConfig{Default: 10, Routes: map[string]int64{"PUT /users/:id": 100}}

	cases := []struct {
		name     string
		method   string
		path     string
		n        int
		chunked  bool
		status   int
		body     string
		handlerd bool
	}{
		{"default: at the cap", http.MethodPost, "/login", 10, false, 200, "10", true},
		{"default: over the cap is refused before the handler", http.MethodPost, "/login", 11, false, 413, "", false},
		{"exception: over default, under its own cap", http.MethodPut, "/users/7", 50, false, 200, "50", true},
		{"exception: over its own cap", http.MethodPut, "/users/7", 101, false, 413, "", false},
		{"exception is per method", http.MethodPost, "/users/7", 50, false, 413, "", false},
		{"unknown route gets the default", http.MethodPost, "/nowhere", 11, false, 413, "", false},
		{"chunked over the cap: the read is cut off", http.MethodPost, "/login", 11, true, 400, "maxbytes", true},
		{"chunked under the cap", http.MethodPost, "/login", 9, true, 200, "9", true},
		{"no body", http.MethodPost, "/login", 0, false, 200, "0", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, reached := bodyLimitRouter(cfg)
			w := serveBody(r, tc.method, tc.path, tc.n, tc.chunked)
			if w.Code != tc.status {
				t.Fatalf("status = %d, want %d (body %q)", w.Code, tc.status, w.Body.String())
			}
			if (*reached == 1) != tc.handlerd {
				t.Fatalf("handler reached = %d, want reached=%v", *reached, tc.handlerd)
			}
			if tc.status == http.StatusRequestEntityTooLarge {
				var env struct {
					Code int `json:"code"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil || env.Code != errcode.NumBodyTooLarge {
					t.Fatalf("envelope = %q, want code %d", w.Body.String(), errcode.NumBodyTooLarge)
				}
				return
			}
			if w.Body.String() != tc.body {
				t.Fatalf("body = %q, want %q", w.Body.String(), tc.body)
			}
		})
	}
}
