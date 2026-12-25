package permission

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/imkerbos/mxid/pkg/authz"
	"github.com/imkerbos/mxid/pkg/tenantscope"
	"gorm.io/gorm"
)

// flagManager records super-admin revocations.
type flagManager struct{ revoked []int64 }

func (m *flagManager) SetSuperAdmin(_ context.Context, _, _, target int64, _ bool) error {
	m.revoked = append(m.revoked, target)
	return nil
}
func (m *flagManager) ListSuperAdmins(context.Context, int64) ([]SuperAdminInfo, error) {
	return nil, nil
}

type failingBindings struct{}

func (failingBindings) EffectiveBindingsForUser(context.Context, int64, int64) ([]authz.EffectiveBinding, error) {
	return nil, context.DeadlineExceeded
}

// Role 10 grants user.read, role 20 grants role.delete, role 1 is super_admin.
// Bindings: 110 of role 10, 111 of role 10 limited to org 7, 120 of role 20.
func revokeFixture(t *testing.T) (*gorm.DB, *Service, *flagManager) {
	t.Helper()
	db := newPermissionReferentDB(t)
	if err := db.AutoMigrate(&Permission{}, &RolePermission{}); err != nil {
		t.Fatal(err)
	}
	sys := db.WithContext(tenantscope.SystemContext())
	org, scope := int64(7), ScopeTypeOrg
	for _, row := range []any{
		&Role{ID: 1, TenantID: 100, Name: "root", Code: SuperAdminRoleCode, Type: 1},
		&Role{ID: 10, TenantID: 100, Name: "reader", Code: "reader", Type: 2},
		&Role{ID: 20, TenantID: 100, Name: "roles", Code: "roles", Type: 2},
		&Permission{ID: 201, TenantID: 100, Code: "user.read"},
		&Permission{ID: 202, TenantID: 100, Code: "role.delete"},
		&RolePermission{ID: 301, RoleID: 10, PermissionID: 201},
		&RolePermission{ID: 302, RoleID: 20, PermissionID: 202},
		&RoleBinding{ID: 110, RoleID: 10, SubjectType: SubjectTypeUser, SubjectID: 5},
		&RoleBinding{ID: 111, RoleID: 10, SubjectType: SubjectTypeUser, SubjectID: 6, ScopeType: &scope, ScopeID: &org},
		&RoleBinding{ID: 120, RoleID: 20, SubjectType: SubjectTypeUser, SubjectID: 6},
	} {
		if err := sys.Create(row).Error; err != nil {
			t.Fatalf("seed %T: %v", row, err)
		}
	}
	m := &flagManager{}
	svc := newPermSvc(t, db)
	svc.superAdmin = m
	return db, svc, m
}

func revoke(svc *Service, callerID int64, binds authz.BindingProvider, path string) (int, string) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Request = c.Request.WithContext(tenantscope.WithTenant(context.Background(), 100))
		c.Set("tenant_id", int64(100))
		c.Set("user_id", callerID)
		if binds != nil {
			c.Set(authz.CtxAuthzKey, authz.NewService(binds, stubAncestry{}))
		}
	})
	r.DELETE("/roles/:id/members/:mid", NewHandler(svc).RemoveMember)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, path, nil))
	return w.Code, w.Body.String()
}

func TestRemoveMember_CallerMustCoverTheRole(t *testing.T) {
	perms := func(codes ...string) stubBindings {
		set := map[string]struct{}{}
		for _, c := range codes {
			set[c] = struct{}{}
		}
		return stubBindings{perms: set}
	}
	// Holds the permission, but only in org 6.
	elsewhere := scopedBinding{"user.read", authz.ScopeOrg}

	for _, tc := range []struct {
		name    string
		caller  int64
		binds   authz.BindingProvider
		path    string
		code    int
		num     string
		binding int64 // the row the request names; 0 = super_admin facade
		gone    bool
	}{
		{"broader role", 9, perms("role.assign", "user.read"), "/roles/20/members/120", 403, "40301", 120, false},
		{"scope beyond their own", 9, elsewhere, "/roles/10/members/111", 403, "40301", 111, false},
		{"covered role", 9, perms("role.assign", "user.read"), "/roles/10/members/110", 200, "", 110, true},
		{"own binding", 5, perms("role.assign", "user.read"), "/roles/10/members/110", 200, "", 110, true},
		{"super admin caller", 9, perms("*"), "/roles/20/members/120", 200, "", 120, true},
		// Naming a role one covers must not reach a binding of another role.
		{"binding of another role", 9, perms("role.assign", "user.read"), "/roles/10/members/120", 404, "40402", 120, false},
		{"binding of another role, super admin", 9, perms("*"), "/roles/10/members/120", 404, "40402", 120, false},
		{"unknown role", 9, perms("role.assign"), "/roles/99/members/120", 404, "40401", 120, false},
		{"no engine", 9, nil, "/roles/10/members/110", 403, "40301", 110, false},
		{"no identity", 0, perms("*"), "/roles/10/members/110", 403, "40301", 110, false},
		{"lookup error", 9, failingBindings{}, "/roles/10/members/110", 403, "40301", 110, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, svc, _ := revokeFixture(t)
			code, body := revoke(svc, tc.caller, tc.binds, tc.path)
			if code != tc.code || !strings.Contains(body, tc.num) || strings.Contains(body, "role.delete") {
				t.Errorf("got %d %s, want %d/%s without the permission", code, body, tc.code, tc.num)
			}
			var left int64
			db.Model(&RoleBinding{}).Where("id = ?", tc.binding).Count(&left)
			if (left == 0) != tc.gone {
				t.Errorf("binding %d: %d left, want gone=%v", tc.binding, left, tc.gone)
			}
		})
	}
}

func TestRemoveMember_OnlySuperAdminRevokesSuperAdmin(t *testing.T) {
	_, svc, m := revokeFixture(t)
	assigner := stubBindings{perms: map[string]struct{}{"role.assign": {}, "user.read": {}, "role.delete": {}}}
	if code, body := revoke(svc, 9, assigner, "/roles/1/members/90"); code != 403 || !strings.Contains(body, "40301") || len(m.revoked) != 0 {
		t.Fatalf("role assigner: %d %s revoked=%v, want 403/40301 and nothing revoked", code, body, m.revoked)
	}
	if code, body := revoke(svc, 9, stubBindings{perms: map[string]struct{}{"*": {}}}, "/roles/1/members/90"); code != 200 || len(m.revoked) != 1 {
		t.Fatalf("super admin: %d %s revoked=%v", code, body, m.revoked)
	}
}

// noRolePerms fails to read what a role grants.
type noRolePerms struct{ Repository }

func (noRolePerms) GetRolePermissions(context.Context, int64) ([]*RolePermission, error) {
	return nil, context.DeadlineExceeded
}

// Not knowing what the role grants must refuse, not read as "grants nothing".
func TestRemoveMember_RolePermissionLookupErrorRefuses(t *testing.T) {
	db, svc, _ := revokeFixture(t)
	svc.repo = noRolePerms{svc.repo}
	caller := stubBindings{perms: map[string]struct{}{"role.assign": {}, "user.read": {}}}
	if code, body := revoke(svc, 9, caller, "/roles/10/members/110"); code != http.StatusForbidden || !strings.Contains(body, "40301") {
		t.Errorf("got %d %s, want 403/40301", code, body)
	}
	var left int64
	db.Model(&RoleBinding{}).Where("id = ?", 110).Count(&left)
	if left != 1 {
		t.Error("the binding was removed")
	}
}
