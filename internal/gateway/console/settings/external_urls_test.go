package settings

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/internal/domain/setting"
	"github.com/imkerbos/mxid/pkg/errcode"
)

// recordingRepo remembers whether anything was stored.
type recordingRepo struct {
	setting.Repository
	saved *setting.Setting
}

func (r *recordingRepo) Upsert(_ context.Context, s *setting.Setting) error {
	r.saved = s
	return nil
}

// In release mode no external URL may be localhost or anything but an absolute
// http(s) URL, and nothing is stored when one is. Clearing a URL (fall back to
// boot config) and debug mode are unaffected.
func TestPutExternalURLsRefusesLocalhostInRelease(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const public = "https://id.example.com"
	fields := map[string]func(string) setting.ExternalURLs{
		"issuer_url": func(v string) setting.ExternalURLs {
			return setting.ExternalURLs{IssuerURL: v, PortalURL: public, ConsoleURL: public}
		},
		"portal_url": func(v string) setting.ExternalURLs {
			return setting.ExternalURLs{IssuerURL: public, PortalURL: v, ConsoleURL: public}
		},
		"console_url": func(v string) setting.ExternalURLs {
			return setting.ExternalURLs{IssuerURL: public, PortalURL: public, ConsoleURL: v}
		},
	}
	for _, tc := range []struct {
		name    string
		release bool
		url     string
		refused bool
	}{
		{"localhost", true, "http://localhost:3501", true},
		{"upper case", true, "http://LOCALHOST:3501", true},
		{"127.0.0.1", true, "http://127.0.0.1:3501", true},
		{"::1", true, "http://[::1]:3501", true},
		{"IPv4-mapped", true, "http://[::ffff:127.0.0.1]:3501", true},
		{"scheme-relative", true, "//localhost:3501", true},
		{"no scheme", true, "localhost:3501", true},
		{"surrounding space", true, " http://localhost:3501 ", true},
		{"public without a scheme", true, "id.example.com", true},
		{"empty", true, "", false},
		{"public", true, public, false},
		{"localhost only in the name", true, "https://localhost.example.com", false},
		{"localhost in debug", false, "http://localhost:3501", false},
	} {
		for field, with := range fields {
			t.Run(tc.name+", "+field, func(t *testing.T) {
				repo := &recordingRepo{}
				h := NewHandler(setting.NewService(repo, nil), nil, nil, 1, nil)
				h.SetReleaseMode(tc.release)
				r := gin.New()
				r.PUT("/external-urls", h.putExternalURLs)
				body, _ := json.Marshal(with(tc.url))
				w := httptest.NewRecorder()
				r.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/external-urls", bytes.NewReader(body)))
				var resp struct {
					Code    int    `json:"code"`
					Message string `json:"message"`
				}
				_ = json.Unmarshal(w.Body.Bytes(), &resp)
				if tc.refused {
					if w.Code != http.StatusBadRequest || resp.Code != errcode.NumInvalidInput || repo.saved != nil {
						t.Fatalf("status=%d body=%s saved=%v, want 400 NumInvalidInput and nothing stored", w.Code, w.Body.String(), repo.saved)
					}
					if !strings.Contains(resp.Message, field) {
						t.Fatalf("message %q does not name %s", resp.Message, field)
					}
					return
				}
				if w.Code != http.StatusOK || repo.saved == nil {
					t.Fatalf("status=%d body=%s, want saved", w.Code, w.Body.String())
				}
			})
		}
	}
}
