package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/safehttp"
)

// SP metadata import by URL. The console used to fetch the URL in the
// browser, which fails for any SP that does not send CORS headers (most of
// them, AWS included). The server fetches instead, so the request runs under
// the SSRF guard: https only, every resolved IP and redirect hop re-checked,
// internal and cloud-metadata addresses refused.

const (
	// SAMLMetadataMaxBytes caps an SP metadata document, pasted or fetched,
	// so a hostile document cannot exhaust the parser's memory.
	SAMLMetadataMaxBytes = 256 * 1024
	// samlMetadataMaxURLLen bounds the URL an administrator may submit.
	samlMetadataMaxURLLen = 2048
	// A timeout alone does not bound memory; SAMLMetadataMaxBytes does.
	samlMetadataFetchTimeout = 10 * time.Second
	// Hosted metadata often sits behind a canonicalising redirect; each hop
	// is re-checked by safehttp, so a few are allowed.
	samlMetadataMaxRedirects = 3
)

// ErrSAMLMetadataFetch wraps the reason a metadata URL was refused or could
// not be fetched. The reason is written for the administrator and carries no
// resolved address or transport detail.
var ErrSAMLMetadataFetch = errors.New("SP metadata URL refused")

func init() {
	errcode.Bind(ErrSAMLMetadataFetch, errcode.Code{HTTP: 400, Num: errcode.NumSAMLMetadataFetchFailed})
}

func rejectSAMLMetadataURL(reason string) error {
	return errcode.WithDetail(fmt.Errorf("%w: %s", ErrSAMLMetadataFetch, reason), reason)
}

// samlMetadataFetcher returns the body of the document at rawURL.
type samlMetadataFetcher func(ctx context.Context, rawURL string) ([]byte, error)

func safeSAMLMetadataFetch() samlMetadataFetcher {
	client := safehttp.New(
		safehttp.WithTimeout(samlMetadataFetchTimeout),
		safehttp.WithMaxRedirects(samlMetadataMaxRedirects),
	)
	return samlMetadataFetchVia(client.Do)
}

// samlMetadataFetchVia classifies the response of do. Split from the client
// so the classification is testable against a local server, which the SSRF
// guard rightly refuses to reach.
func samlMetadataFetchVia(do func(*http.Request) (*http.Response, error)) samlMetadataFetcher {
	return func(ctx context.Context, rawURL string) ([]byte, error) {
		if err := validateSAMLMetadataURL(rawURL); err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, rejectSAMLMetadataURL("invalid URL")
		}
		req.Header.Set("Accept", "application/samlmetadata+xml, application/xml, text/xml")
		resp, err := do(req)
		if err != nil {
			// The cause can name a resolved internal address: it is not echoed.
			switch {
			case errors.Is(err, safehttp.ErrTooManyRedirects):
				return nil, rejectSAMLMetadataURL("too many redirects")
			case errors.Is(err, safehttp.ErrDisallowedAddress), errors.Is(err, safehttp.ErrDisallowedScheme):
				return nil, rejectSAMLMetadataURL("the host is not allowed")
			}
			return nil, rejectSAMLMetadataURL("the URL could not be fetched")
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, rejectSAMLMetadataURL(fmt.Sprintf("HTTP %d", resp.StatusCode))
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, SAMLMetadataMaxBytes+1))
		if err != nil {
			return nil, rejectSAMLMetadataURL("the URL could not be fetched")
		}
		if len(body) > SAMLMetadataMaxBytes {
			return nil, rejectSAMLMetadataURL(fmt.Sprintf("larger than %d KB", SAMLMetadataMaxBytes/1024))
		}
		if len(body) == 0 {
			return nil, rejectSAMLMetadataURL("empty document")
		}
		return body, nil
	}
}

// validateSAMLMetadataURL accepts an absolute https URL without credentials.
// safehttp enforces the scheme again; checking here gives a clear reason.
func validateSAMLMetadataURL(rawURL string) error {
	if rawURL == "" || len(rawURL) > samlMetadataMaxURLLen {
		return rejectSAMLMetadataURL(fmt.Sprintf("the URL must be 1 to %d characters", samlMetadataMaxURLLen))
	}
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return rejectSAMLMetadataURL("the URL must be an absolute https URL")
	}
	if u.User != nil {
		return rejectSAMLMetadataURL("the URL must not carry credentials")
	}
	return nil
}

// ImportSAMLSPMetadataFromURL fetches an SP metadata document through the
// SSRF-guarded client and imports it like a pasted one.
func (s *Service) ImportSAMLSPMetadataFromURL(ctx context.Context, id int64, rawURL string) (map[string]any, error) {
	fetch := s.samlMetadataFetch
	if fetch == nil {
		fetch = safeSAMLMetadataFetch()
	}
	raw, err := fetch(ctx, rawURL)
	if err != nil {
		return nil, err
	}
	return s.ImportSAMLSPMetadata(ctx, id, raw)
}
