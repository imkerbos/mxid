package externalidp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"gorm.io/datatypes"
	"gorm.io/gorm"

	"github.com/imkerbos/mxid/pkg/authz"
	"github.com/imkerbos/mxid/pkg/ee/license"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/snowflake"
)

// memRepo is an in-memory Repository for the CRUD paths.
type memRepo struct {
	mu   sync.Mutex
	rows map[int64]*ExternalIDP
}

func newMemRepo(rows ...*ExternalIDP) *memRepo {
	r := &memRepo{rows: map[int64]*ExternalIDP{}}
	for _, row := range rows {
		r.rows[row.ID] = row
	}
	return r
}

func (r *memRepo) Create(_ context.Context, idp *ExternalIDP) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := *idp
	r.rows[idp.ID] = &cp
	return nil
}

func (r *memRepo) GetByID(_ context.Context, id int64) (*ExternalIDP, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	row, ok := r.rows[id]
	if !ok {
		return nil, gorm.ErrRecordNotFound
	}
	cp := *row
	return &cp, nil
}

func (r *memRepo) GetByCode(_ context.Context, tenantID int64, code string) (*ExternalIDP, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, row := range r.rows {
		if row.TenantID == tenantID && row.Code == code {
			cp := *row
			return &cp, nil
		}
	}
	return nil, gorm.ErrRecordNotFound
}

func (r *memRepo) Update(_ context.Context, idp *ExternalIDP) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := *idp
	r.rows[idp.ID] = &cp
	return nil
}

func (r *memRepo) Delete(_ context.Context, id int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.rows, id)
	return nil
}

func (r *memRepo) List(_ context.Context, tenantID int64, enabledOnly bool) ([]*ExternalIDP, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []*ExternalIDP{}
	for _, row := range r.rows {
		if row.TenantID != tenantID || (enabledOnly && row.Status != StatusEnabled) {
			continue
		}
		cp := *row
		out = append(out, &cp)
	}
	return out, nil
}

type stubProvider struct{ t string }

func (p stubProvider) Type() string { return p.t }
func (stubProvider) Authorize(context.Context, *AuthorizeRequest) (*AuthorizeResponse, error) {
	return &AuthorizeResponse{URL: "https://idp.example.com/auth"}, nil
}
func (stubProvider) Exchange(context.Context, *CallbackRequest) (*ExternalIdentity, error) {
	return &ExternalIdentity{}, nil
}

const (
	licTenant   = int64(42)
	typeLicTest = "lictest"
	typeFree    = "freetest"
)

// licenseService wires a Service whose registry has one licensed and one free
// type plus TypeOIDC (free), and whose license answer is fixed by licensed.
func licenseService(t *testing.T, repo Repository, licensed bool) *Service {
	t.Helper()
	reg := NewRegistry()
	reg.RegisterLicensed(typeLicTest, func(idp *ExternalIDP) (Provider, error) { return stubProvider{t: idp.Type}, nil })
	reg.Register(typeFree, func(idp *ExternalIDP) (Provider, error) { return stubProvider{t: idp.Type}, nil })
	reg.Register(TypeOIDC, func(idp *ExternalIDP) (Provider, error) { return stubProvider{t: idp.Type}, nil })
	gen, err := snowflake.New(1)
	if err != nil {
		t.Fatalf("snowflake: %v", err)
	}
	return &Service{
		repo:      repo,
		registry:  reg,
		idGen:     gen,
		masterKey: testMasterKey(t),
		hasFeature: func(f license.Feature) bool {
			return licensed && f == license.FeatureExternalIDP
		},
	}
}

func TestRegistry_RequiresLicenseIsPerType(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterLicensed("a", func(*ExternalIDP) (Provider, error) { return nil, nil })
	reg.Register("b", func(*ExternalIDP) (Provider, error) { return nil, nil })
	if !reg.RequiresLicense("a") || reg.RequiresLicense("b") || reg.RequiresLicense("unknown") {
		t.Fatalf("RequiresLicense wrong: a=%v b=%v unknown=%v", reg.RequiresLicense("a"), reg.RequiresLicense("b"), reg.RequiresLicense("unknown"))
	}
	got := reg.TypeInfos()
	want := []TypeInfo{{Type: "a", RequiresLicense: true}, {Type: "b", RequiresLicense: false}}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("TypeInfos = %+v, want %+v", got, want)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("duplicate RegisterLicensed did not panic")
		}
	}()
	reg.RegisterLicensed("b", func(*ExternalIDP) (Provider, error) { return nil, nil })
}

func createReq(typ, code string) *CreateRequest {
	return &CreateRequest{Type: typ, Name: code, Code: code, Config: map[string]any{"client_secret": "s3cret-value"}}
}

func TestCreate_LicensePerType(t *testing.T) {
	cases := []struct {
		name     string
		typ      string
		licensed bool
		wantErr  error
	}{
		{"licensed type without license is refused", typeLicTest, false, ErrLicenseRequired},
		{"licensed type with license is allowed", typeLicTest, true, nil},
		{"free type without license is allowed", typeFree, false, nil},
		{"oidc without license is allowed", TypeOIDC, false, nil},
		{"oidc with license is allowed", TypeOIDC, true, nil},
		{"unknown type keeps its own error", "nosuchtype", false, ErrUnknownProvider},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := newMemRepo()
			svc := licenseService(t, repo, tc.licensed)
			_, err := svc.Create(context.Background(), licTenant, createReq(tc.typ, "c"+strconv.Itoa(i)))
			if tc.wantErr == nil && err != nil {
				t.Fatalf("Create: %v", err)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("Create err = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil && len(repo.rows) != 0 {
				t.Fatal("a refused create still wrote a row")
			}
		})
	}
}

func TestUpdate_LicenseOnlyGatesEnabling(t *testing.T) {
	enabled, disabled := StatusEnabled, StatusDisabled
	name := "renamed"
	cases := []struct {
		name       string
		typ        string
		stored     int
		licensed   bool
		req        UpdateRequest
		wantDenied bool
	}{
		{"enable licensed type without license", typeLicTest, StatusDisabled, false, UpdateRequest{Status: &enabled}, true},
		{"enable licensed type with license", typeLicTest, StatusDisabled, true, UpdateRequest{Status: &enabled}, false},
		{"enable free type without license", typeFree, StatusDisabled, false, UpdateRequest{Status: &enabled}, false},
		{"enable oidc without license", TypeOIDC, StatusDisabled, false, UpdateRequest{Status: &enabled}, false},
		{"disable licensed type without license", typeLicTest, StatusEnabled, false, UpdateRequest{Status: &disabled}, false},
		{"re-send enabled on an enabled row without license", typeLicTest, StatusEnabled, false, UpdateRequest{Status: &enabled, Name: &name}, false},
		{"rename a disabled licensed row without license", typeLicTest, StatusDisabled, false, UpdateRequest{Name: &name}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			row := &ExternalIDP{ID: 7, TenantID: licTenant, Type: tc.typ, Code: "x", Status: tc.stored, Config: datatypes.JSON("{}")}
			repo := newMemRepo(row)
			svc := licenseService(t, repo, tc.licensed)
			_, err := svc.Update(context.Background(), 7, &tc.req)
			if tc.wantDenied {
				if !errors.Is(err, ErrLicenseRequired) {
					t.Fatalf("Update err = %v, want ErrLicenseRequired", err)
				}
				if repo.rows[7].Status != tc.stored {
					t.Fatal("a refused update still changed the row")
				}
				return
			}
			if err != nil {
				t.Fatalf("Update: %v", err)
			}
		})
	}
}

func TestDelete_NoLicenseNeeded(t *testing.T) {
	row := &ExternalIDP{ID: 8, TenantID: licTenant, Type: typeLicTest, Code: "x", Status: StatusEnabled, Config: datatypes.JSON("{}")}
	repo := newMemRepo(row)
	svc := licenseService(t, repo, false)
	if err := svc.Delete(context.Background(), 8); err != nil {
		t.Fatalf("Delete without license: %v", err)
	}
	if len(repo.rows) != 0 {
		t.Fatal("row not deleted")
	}
}

// The handlers must turn ErrLicenseRequired into the exact 403 the old
// RequireFeature middleware sent, so the shipped frontend still localizes it.
func TestAdminHandler_LicenseRequiredWireContract(t *testing.T) {
	gin.SetMode(gin.TestMode)
	row := &ExternalIDP{ID: 9, TenantID: licTenant, Type: typeLicTest, Code: "dis", Status: StatusDisabled, Config: datatypes.JSON("{}")}

	cases := []struct {
		name     string
		licensed bool
		method   string
		path     string
		body     string
		want     int
	}{
		{"create licensed type, no license", false, http.MethodPost, "/idps", `{"type":"lictest","name":"n","code":"new1","config":{}}`, http.StatusForbidden},
		{"create oidc, no license", false, http.MethodPost, "/idps", `{"type":"oidc","name":"n","code":"new2","config":{}}`, http.StatusCreated},
		{"create licensed type, licensed", true, http.MethodPost, "/idps", `{"type":"lictest","name":"n","code":"new3","config":{}}`, http.StatusCreated},
		{"enable licensed type, no license", false, http.MethodPut, "/idps/9", `{"status":1}`, http.StatusForbidden},
		{"enable licensed type, licensed", true, http.MethodPut, "/idps/9", `{"status":1}`, http.StatusOK},
		{"disable licensed type, no license", false, http.MethodPut, "/idps/9", `{"status":2}`, http.StatusOK},
		{"delete licensed type, no license", false, http.MethodDelete, "/idps/9", ``, http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r0 := *row
			svc := licenseService(t, newMemRepo(&r0), tc.licensed)
			h := NewAdminHandler(svc, licTenant)
			r := gin.New()
			r.POST("/idps", h.Create)
			r.PUT("/idps/:id", h.Update)
			r.DELETE("/idps/:id", h.Delete)
			w := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			r.ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d (body=%s)", w.Code, tc.want, w.Body.String())
			}
			if tc.want == http.StatusForbidden {
				var body struct {
					Code    int    `json:"code"`
					Message string `json:"message"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
					t.Fatalf("decode: %v", err)
				}
				if body.Code != errcode.NumEEFeatureRequired {
					t.Fatalf("code = %d, want NumEEFeatureRequired (%d)", body.Code, errcode.NumEEFeatureRequired)
				}
				if body.Message != "this feature requires an Enterprise Edition license" {
					t.Fatalf("message = %q", body.Message)
				}
			}
		})
	}
}

func TestAdminHandler_TypeInfo(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := licenseService(t, newMemRepo(), false)
	h := NewAdminHandler(svc, licTenant)
	r := gin.New()
	r.GET("/type-info", h.ListTypeInfo)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/type-info", nil))
	var body struct {
		Data []TypeInfo `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v (%s)", err, w.Body.String())
	}
	got := map[string]bool{}
	for _, ti := range body.Data {
		got[ti.Type] = ti.RequiresLicense
	}
	if len(got) != 3 || !got[typeLicTest] || got[typeFree] || got[TypeOIDC] {
		t.Fatalf("type-info = %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"requires_license"`) {
		t.Fatalf("missing requires_license key: %s", w.Body.String())
	}
}

// Rows of a type this binary has no connector for must not reach the login
// pages (their button can only fail), but the admin list keeps them.
func TestListPublic_HidesUnregisteredTypes(t *testing.T) {
	repo := newMemRepo(
		&ExternalIDP{ID: 1, TenantID: licTenant, Type: TypeOIDC, Code: "ok", Status: StatusEnabled, Config: datatypes.JSON(`{"client_secret":"x"}`)},
		&ExternalIDP{ID: 2, TenantID: licTenant, Type: "lark", Code: "orphan", Status: StatusEnabled, Config: datatypes.JSON("{}")},
	)
	svc := licenseService(t, repo, false)
	pub, err := svc.ListPublic(context.Background(), licTenant)
	if err != nil {
		t.Fatalf("ListPublic: %v", err)
	}
	if len(pub) != 1 || pub[0].Code != "ok" {
		t.Fatalf("ListPublic = %+v, want only the oidc row", pub)
	}
	if string(pub[0].Config) != "{}" {
		t.Fatalf("public row leaks config: %s", pub[0].Config)
	}
	all, err := svc.List(context.Background(), licTenant, false)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("admin List = %d rows, want 2", len(all))
	}
}

// TypeOIDC's client_secret is encrypted at rest and never in the masked view.
func TestOIDCClientSecret_EncryptedAndMasked(t *testing.T) {
	repo := newMemRepo()
	svc := licenseService(t, repo, false)
	idp, err := svc.Create(context.Background(), licTenant, &CreateRequest{
		Type: TypeOIDC, Name: "corp", Code: "corp",
		Config: map[string]any{"issuer": "https://op.example.com", "client_id": "cid", "client_secret": "plain-secret-value"},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	stored := string(repo.rows[idp.ID].Config)
	if strings.Contains(stored, "plain-secret-value") {
		t.Fatalf("client_secret stored in plaintext: %s", stored)
	}
	var cfg map[string]any
	_ = json.Unmarshal(repo.rows[idp.ID].Config, &cfg)
	if s, _ := cfg["client_secret"].(string); !strings.HasPrefix(s, encPrefix) {
		t.Fatalf("client_secret not encrypted: %v", cfg["client_secret"])
	}
	out, err := json.Marshal(Mask(repo.rows[idp.ID]))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(out), "plain-secret-value") || strings.Contains(string(out), encPrefix) {
		t.Fatalf("masked view carries the secret: %s", out)
	}
	var view struct {
		Config    map[string]any  `json:"config"`
		SecretSet map[string]bool `json:"secret_set"`
	}
	if err := json.Unmarshal(out, &view); err != nil {
		t.Fatalf("decode masked: %v", err)
	}
	if _, ok := view.Config["client_secret"]; ok || !view.SecretSet["client_secret"] {
		t.Fatalf("masked view wrong: %s", out)
	}
}

// With no test stand-in the rule reads the process license: CE must refuse a
// licensed type.
func TestRequireTypeLicense_DefaultsToCurrentLicense(t *testing.T) {
	prev := license.Current()
	t.Cleanup(func() { license.SetCurrent(prev) })
	license.SetCurrent(license.CE())

	svc := licenseService(t, newMemRepo(), true)
	svc.hasFeature = nil
	if _, err := svc.Create(context.Background(), licTenant, createReq(typeLicTest, "dflt1")); !errors.Is(err, ErrLicenseRequired) {
		t.Fatalf("CE license, licensed type: err = %v, want ErrLicenseRequired", err)
	}
	if _, err := svc.Create(context.Background(), licTenant, createReq(TypeOIDC, "dflt2")); err != nil {
		t.Fatalf("CE license, oidc: %v", err)
	}
}

type permBindings struct{ perms map[int64][]string }

func (b permBindings) EffectiveBindingsForUser(_ context.Context, _, userID int64) ([]authz.EffectiveBinding, error) {
	set := map[string]struct{}{}
	for _, p := range b.perms[userID] {
		set[p] = struct{}{}
	}
	return []authz.EffectiveBinding{{RoleID: 1, Permissions: set, ScopeType: authz.ScopeGlobal}}, nil
}

type noOrgs struct{}

func (noOrgs) IsAncestorOrSelf(context.Context, int64, int64) (bool, error) { return false, nil }

// type-info must be declared to the deny-by-default gateway (authz.Protect) and
// enforce idp.read (authz.Require). Mounted exactly as initFeature does, under
// the hard-mode gateway.
func TestTypeInfoRoutePermission(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const path = "/api/v1/console/external-idps/type-info"
	svc := licenseService(t, newMemRepo(), false)
	az := authz.NewService(permBindings{perms: map[int64][]string{1: {"idp.read"}, 2: {"idp.update"}}}, noOrgs{})

	r := gin.New()
	console := r.Group("/api/v1/console")
	console.Use(func(c *gin.Context) {
		uid, _ := strconv.ParseInt(c.GetHeader("X-Test-User"), 10, 64)
		c.Set("user_id", uid)
		c.Set("tenant_id", licTenant)
		c.Next()
	})
	authz.Install(console, az)
	console.Use(authz.Gateway(authz.GatewayConfig{AuditOnly: false}))
	NewAdminHandler(svc, licTenant).RegisterRoutes(console)

	// Checked before any request: Require self-registers at request time,
	// which would hide a missing Protect.
	if !authz.IsRegistered(http.MethodGet, path) {
		t.Fatal("type-info is not declared to the authz gateway")
	}
	get := func(user string) int {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Test-User", user)
		r.ServeHTTP(w, req)
		return w.Code
	}
	if code := get("1"); code != http.StatusOK {
		t.Fatalf("holder of idp.read: status %d", code)
	}
	if code := get("2"); code != http.StatusForbidden {
		t.Fatalf("user without idp.read: status %d, want 403", code)
	}
}
