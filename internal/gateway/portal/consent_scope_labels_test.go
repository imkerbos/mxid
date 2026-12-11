package portal

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

// labelingQuerier allows app 7 and describes one resource scope.
type labelingQuerier struct {
	listConsentQuerier
	err error
}

func (q labelingQuerier) ScopeLabels(_ context.Context, appID int64, scopes []string) (map[string]string, error) {
	if q.err != nil {
		return nil, q.err
	}
	out := map[string]string{}
	for _, s := range scopes {
		if appID == 7 && s == "gw:write" {
			out[s] = "Change dashboards"
		}
		// A labeler must not be able to relabel a standard scope.
		if s == "openid" {
			out[s] = "forged"
		}
	}
	return out, nil
}

func previewLabels(t *testing.T, q ConsentQuerier) map[string]string {
	t.Helper()
	gin.SetMode(gin.TestMode)
	h := &consentHandler{queryier: q, tenantID: 1}
	r := gin.New()
	r.Use(withUser(9))
	r.GET("/consent/preview", h.preview)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/consent/preview?app_id=7&scope=openid&scope=gw:write&scope=gw:other", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("preview = %d %s", w.Code, w.Body.String())
	}
	var env struct {
		Data struct {
			Scopes []struct{ Scope, Label string } `json:"scopes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, s := range env.Data.Scopes {
		out[s.Scope] = s.Label
	}
	return out
}

func TestConsentPreview_ResourceScopeLabels(t *testing.T) {
	got := previewLabels(t, labelingQuerier{listConsentQuerier: listConsentQuerier{allowedAppID: 7}})
	if got["gw:write"] != "Change dashboards" {
		t.Errorf("gw:write label = %q", got["gw:write"])
	}
	if got["gw:other"] != "gw:other" {
		t.Errorf("undescribed scope label = %q, want its raw name", got["gw:other"])
	}
	if got["openid"] != scopeDescriptions["openid"] {
		t.Errorf("standard scope relabeled: %q", got["openid"])
	}
}

// A failed lookup keeps the page usable with raw names.
func TestConsentPreview_LabelLookupFailure(t *testing.T) {
	got := previewLabels(t, labelingQuerier{listConsentQuerier: listConsentQuerier{allowedAppID: 7}, err: errors.New("db down")})
	if got["gw:write"] != "gw:write" {
		t.Errorf("label after failure = %q, want raw name", got["gw:write"])
	}
}
