package settings

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

// In release mode a localhost portal URL is refused before anything is stored;
// clearing it (fall back to boot config) and debug mode are unaffected.
func TestPutExternalURLsRefusesALocalhostPortalInRelease(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		name    string
		release bool
		portal  string
		refused bool
	}{
		{"localhost", true, "http://localhost:3501", true},
		{"127.0.0.1", true, "http://127.0.0.1:3501", true},
		{"::1", true, "http://[::1]:3501", true},
		{"empty", true, "", false},
		{"public", true, "https://id.example.com", false},
		{"localhost in debug", false, "http://localhost:3501", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := &recordingRepo{}
			h := NewHandler(setting.NewService(repo, nil), nil, nil, 1, nil)
			h.SetReleaseMode(tc.release)
			r := gin.New()
			r.PUT("/external-urls", h.putExternalURLs)
			body, _ := json.Marshal(setting.ExternalURLs{PortalURL: tc.portal})
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/external-urls", bytes.NewReader(body)))
			var resp struct {
				Code int `json:"code"`
			}
			_ = json.Unmarshal(w.Body.Bytes(), &resp)
			if tc.refused {
				if w.Code != http.StatusBadRequest || resp.Code != errcode.NumInvalidInput || repo.saved != nil {
					t.Fatalf("status=%d body=%s saved=%v, want 400 NumInvalidInput and nothing stored", w.Code, w.Body.String(), repo.saved)
				}
				return
			}
			if w.Code != http.StatusOK || repo.saved == nil {
				t.Fatalf("status=%d body=%s, want saved", w.Code, w.Body.String())
			}
		})
	}
}
