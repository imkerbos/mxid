package app

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/imkerbos/mxid/internal/domain/user"
	"github.com/imkerbos/mxid/pkg/tenantscope"
)

// The names an id_token can carry, looked up over the real user repository with
// the tenant plugin on and no tenant in the caller's context.
func TestOIDCSubjectUsers(t *testing.T) {
	x := newExtLogin(t)
	ctx := context.Background()
	for _, u := range []struct {
		id, tenant int64
		name, mail string
	}{
		{901, extTenant, "Carol", "Carol@Example.com"},
		{902, extTenant, "carol2", "carol@example.com"},
		{903, extTenant + 1, "carol", "carol@example.com"},
		{904, extTenant, "gone", "gone@example.com"},
	} {
		row := &user.User{ID: u.id, TenantID: u.tenant, Username: u.name, Email: &u.mail, Status: user.StatusActive}
		if err := x.db.WithContext(tenantscope.WithSystem(ctx)).Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := x.module.Repo.Delete(tenantscope.WithTenant(ctx, extTenant), 904); err != nil {
		t.Fatal(err)
	}

	users := oidcSubjectUsers{repo: x.module.Repo}
	for name, tc := range map[string]struct {
		find func(context.Context, int64, string) ([]int64, error)
		arg  string
		want []int64
	}{
		"username ignores case":  {users.UserIDsByUsername, "cAROL", []int64{901}},
		"address held twice":     {users.UserIDsByEmail, "CAROL@example.com", []int64{901, 902}},
		"deleted user":           {users.UserIDsByUsername, "gone", []int64{}},
		"deleted user's address": {users.UserIDsByEmail, "gone@example.com", []int64{}},
		"unknown":                {users.UserIDsByUsername, "nobody", []int64{}},
	} {
		got, err := tc.find(ctx, extTenant, tc.arg)
		slices.Sort(got)
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v %v, want %v", name, got, err, tc.want)
		}
	}
	if _, err := users.UserIDsByUsername(ctx, 0, "carol"); err == nil {
		t.Error("a lookup without a tenant was answered")
	}
}

// Nothing fails at startup when the lookup is left out, and wireOIDCOP cannot be
// run in a unit test, so this reads the wiring.
func TestOIDCSubjectUsersAreWired(t *testing.T) {
	src, err := os.ReadFile("adapters_oidcop.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "WithSubjectUsers(oidcSubjectUsers{repo: user.NewGormRepository(a.DB)}, tenantResolver, a.Config.Tenant.DefaultID)") {
		t.Error("the OIDC storage is not given the user lookup")
	}
}
