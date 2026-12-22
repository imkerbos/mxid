package externalidp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"gorm.io/datatypes"

	"github.com/imkerbos/mxid/pkg/errcode"
)

func TestValidateIDPCode(t *testing.T) {
	for _, c := range []string{"a", "0", "lark", "corp-sso", "corp_sso", "feishu2", "9a-b_c", strings.Repeat("a", 64)} {
		if err := ValidateIDPCode(c); err != nil {
			t.Errorf("ValidateIDPCode(%q) = %v, want nil", c, err)
		}
	}
	bad := []string{
		"", "a/b", "a?b", "a#b", "a b", " a", "a ", "{code}", "Lark", "LARK",
		"-lead", "_lead", strings.Repeat("a", 65), "a.b", "a%2Fb", "飞书", "a\nb",
	}
	for _, c := range bad {
		err := ValidateIDPCode(c)
		if !errors.Is(err, ErrInvalidIDPCode) {
			t.Errorf("ValidateIDPCode(%q) = %v, want ErrInvalidIDPCode", c, err)
		}
	}
}

func TestCreate_RejectsMalformedCode(t *testing.T) {
	for _, code := range []string{"a/b", "a?b", "a b", "{code}", "Corp", "-x", strings.Repeat("b", 65)} {
		repo := newMemRepo()
		svc := licenseService(t, repo, false)
		_, err := svc.Create(context.Background(), licTenant, createReq(TypeOIDC, code))
		if !errors.Is(err, ErrInvalidIDPCode) {
			t.Fatalf("Create(%q) err = %v, want ErrInvalidIDPCode", code, err)
		}
		if len(repo.rows) != 0 {
			t.Fatalf("Create(%q) was refused but still wrote a row", code)
		}
	}
}

// The wire contract: 400 with the generic NumInvalidInput, whose message the
// SPA shows as sent. A localized code would replace it with an unrelated sentence.
func TestAdminHandler_CreateMalformedCodeWire(t *testing.T) {
	gin.SetMode(gin.TestMode)
	repo := newMemRepo()
	h := NewAdminHandler(licenseService(t, repo, false), licTenant)
	r := gin.New()
	r.POST("/idps", h.Create)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/idps", strings.NewReader(`{"type":"oidc","name":"n","code":"a/b","config":{}}`))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body=%s)", w.Code, w.Body.String())
	}
	var body struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Code != errcode.NumInvalidInput {
		t.Fatalf("code = %d, want NumInvalidInput (%d)", body.Code, errcode.NumInvalidInput)
	}
	if !strings.Contains(body.Message, "lowercase") || !strings.Contains(body.Message, `"a/b"`) {
		t.Fatalf("message does not name the rule and the input: %q", body.Message)
	}
	if len(repo.rows) != 0 {
		t.Fatal("a refused create still wrote a row")
	}
}

// Rows stored before the rule existed must keep working: the rule is create-only.
func TestLegacyNonConformingCode_StillManageable(t *testing.T) {
	const legacy = "Legacy Code/1"
	repo := newMemRepo(&ExternalIDP{ID: 11, TenantID: licTenant, Type: TypeOIDC, Code: legacy, Status: StatusEnabled, Config: datatypes.JSON("{}")})
	svc := licenseService(t, repo, false)
	ctx := context.Background()

	all, err := svc.List(ctx, licTenant, false)
	if err != nil || len(all) != 1 || all[0].Code != legacy {
		t.Fatalf("List = %+v, %v", all, err)
	}
	pub, err := svc.ListPublic(ctx, licTenant)
	if err != nil || len(pub) != 1 {
		t.Fatalf("ListPublic = %+v, %v", pub, err)
	}
	name := "renamed"
	if _, err := svc.Update(ctx, 11, &UpdateRequest{Name: &name}); err != nil {
		t.Fatalf("rename: %v", err)
	}
	disabled := StatusDisabled
	if _, err := svc.Update(ctx, 11, &UpdateRequest{Status: &disabled}); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if repo.rows[11].Status != StatusDisabled || repo.rows[11].Code != legacy {
		t.Fatalf("row after update = %+v", repo.rows[11])
	}
	if err := svc.Delete(ctx, 11); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if len(repo.rows) != 0 {
		t.Fatal("row not deleted")
	}
}
