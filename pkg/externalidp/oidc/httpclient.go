package oidc

import (
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/imkerbos/mxid/pkg/safehttp"
)

// httpTimeout bounds each call to the upstream OP; a login is blocked on it.
const httpTimeout = 10 * time.Second

// maxResponseBody caps every upstream body read through this client. Reading
// past it is an error, which discovery and userinfo report as "too large";
// the JWKS fetch fails the same way (zitadel also caps it at 1 MiB). The token
// response is read by oauth2 through its own 1 MiB LimitReader, so there an
// oversized body is truncated and fails to parse instead. Legitimate bodies
// are a few KiB; a timeout does not bound memory.
const maxResponseBody = 1 << 20

var (
	errResponseTooLarge = errors.New("oidc: upstream response too large")
	errNoTransport      = errors.New("oidc: base client has no transport")
)

// productionClient is the only client the registered factory uses: safehttp
// re-checks the resolved address on every dial and redirect, so an issuer, or
// an endpoint its discovery names, cannot point the server at an internal
// address. Shared so the transport's connection pool is reused across logins.
var productionClient = sync.OnceValues(func() (*http.Client, error) {
	return cappedClient(safehttp.New(safehttp.WithTimeout(httpTimeout)).HTTPClient())
})

// cappedClient returns a copy of base whose responses fail once they exceed
// maxResponseBody. Redirect policy and timeout are kept from base. A nil
// Transport is refused: net/http would fall back to http.DefaultTransport,
// which has no SSRF guard.
func cappedClient(base *http.Client) (*http.Client, error) {
	if base == nil || base.Transport == nil {
		return nil, errNoTransport
	}
	c := *base
	c.Transport = &capTransport{base: base.Transport, max: maxResponseBody}
	return &c, nil
}

type capTransport struct {
	base http.RoundTripper
	max  int64
}

func (t *capTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.ContentLength > t.max {
		_ = resp.Body.Close()
		return nil, errResponseTooLarge
	}
	resp.Body = &capBody{rc: resp.Body, left: t.max}
	return resp, nil
}

// capBody errors rather than truncating, so an oversized document can never
// parse as a shorter valid one.
type capBody struct {
	rc   io.ReadCloser
	left int64
}

func (b *capBody) Read(p []byte) (int, error) {
	if b.left <= 0 {
		var one [1]byte
		n, err := b.rc.Read(one[:])
		if n > 0 {
			return 0, errResponseTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.rc.Read(p)
	b.left -= int64(n)
	return n, err
}

func (b *capBody) Close() error { return b.rc.Close() }
