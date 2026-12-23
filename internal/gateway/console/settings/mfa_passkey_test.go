package settings

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/internal/domain/passkey"
	"github.com/imkerbos/mxid/internal/domain/setting"
	"github.com/imkerbos/mxid/pkg/errcode"
)

// A passkey_rp_id that the injected validator refuses (or any value when no
// validator is wired) is rejected before anything is stored.
func TestPutMFARejectsBadPasskeyRPID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		name      string
		validator func(context.Context, string) error
	}{
		{"validator refuses", func(context.Context, string) error { return errors.New("no") }},
		{"no validator wired", nil},
	} {
		h := NewHandler(nil, nil, nil, 1, nil) // a nil setting service would panic if Set were reached
		h.SetPasskeyRPIDValidator(tc.validator)
		r := gin.New()
		r.PUT("/mfa", h.putMFA)
		body, _ := json.Marshal(map[string]any{"mode": "off", "passkey_rp_id": " example.org "})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/mfa", bytes.NewReader(body)))
		var resp struct {
			Code int `json:"code"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		if w.Code != http.StatusBadRequest || resp.Code != errcode.NumPasskeyRPIDInvalid {
			t.Errorf("%s: %d %s", tc.name, w.Code, w.Body.String())
		}
	}
}

// Saving external URLs refuses a portal URL the stored passkey_rp_id no longer
// fits, before anything is stored, with the catalogued code; any other
// validator failure is a 500, never a silent save.
func TestPutExternalURLsRechecksPasskeyRPID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		name     string
		err      error
		wantHTTP int
		wantCode int
	}{
		{"override no longer fits", fmt.Errorf("check: %w", passkey.ErrRPIDInvalid), http.StatusBadRequest, errcode.NumPasskeyRPIDInvalid},
		{"settings unreadable", errors.New("db down"), http.StatusInternalServerError, 0},
	} {
		h := NewHandler(nil, nil, nil, 1, nil) // a nil setting service would panic if Set were reached
		var gotPortal string
		h.SetPasskeyPortalValidator(func(_ context.Context, portalURL string) error {
			gotPortal = portalURL
			return tc.err
		})
		r := gin.New()
		r.PUT("/external-urls", h.putExternalURLs)
		body, _ := json.Marshal(map[string]any{"portal_url": "https://id.example.org"})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/external-urls", bytes.NewReader(body)))
		var resp struct {
			Code int `json:"code"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		if w.Code != tc.wantHTTP || (tc.wantCode != 0 && resp.Code != tc.wantCode) {
			t.Errorf("%s: %d %s", tc.name, w.Code, w.Body.String())
		}
		if gotPortal != "https://id.example.org" {
			t.Errorf("%s: validator saw %q", tc.name, gotPortal)
		}
	}
}

// memSettings is an in-memory settings store: the real Upsert stamps the row
// with a PostgreSQL function, which sqlite does not have. err fails reads.
type memSettings struct {
	setting.Repository
	rows   map[string]*setting.Setting
	err    error
	writes int
}

func (m *memSettings) Get(_ context.Context, key string, _ int64) (*setting.Setting, error) {
	if m.err != nil {
		return nil, m.err
	}
	if row, ok := m.rows[key]; ok {
		return row, nil
	}
	return nil, setting.ErrNotFound
}

func (m *memSettings) Upsert(_ context.Context, row *setting.Setting) error {
	m.writes++
	m.rows[row.Key] = row
	return nil
}

// A client that leaves passkey_rp_id out keeps the stored value: clearing it
// invalidates every registered passkey, which takes an explicit "".
func TestPutMFAKeepsAnOmittedPasskeyRPID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	repo := &memSettings{rows: map[string]*setting.Setting{}}
	svc := setting.NewService(repo, nil)
	h := NewHandler(svc, nil, nil, 1, nil)
	h.SetPasskeyRPIDValidator(func(context.Context, string) error { return nil })
	r := gin.New()
	r.PUT("/mfa", h.putMFA)
	put := func(body string) int {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/mfa", bytes.NewReader([]byte(body))))
		return w.Code
	}
	for _, tc := range []struct{ body, mode, rpID string }{
		{`{"mode":"off","passkey_rp_id":" example.org "}`, "off", "example.org"},
		{`{"mode":"all","step_up_window_seconds":60}`, "all", "example.org"},
		{`{"mode":"off","passkey_rp_id":""}`, "off", ""},
	} {
		if code := put(tc.body); code != http.StatusOK {
			t.Fatalf("%s: %d", tc.body, code)
		}
		p, err := svc.MFAPolicy(context.Background(), 1)
		if err != nil || p.Mode != tc.mode || p.PasskeyRPID != tc.rpID {
			t.Fatalf("%s: stored %+v, %v", tc.body, p, err)
		}
	}
	// What is stored cannot be read: refuse rather than guess.
	writes := repo.writes
	repo.err = errors.New("db down")
	svc = setting.NewService(repo, nil) // a new one: nothing cached
	h.service = svc
	if code := put(`{"mode":"all"}`); code != http.StatusInternalServerError || repo.writes != writes {
		t.Fatalf("unreadable settings: %d, %d writes", code, repo.writes-writes)
	}
}
