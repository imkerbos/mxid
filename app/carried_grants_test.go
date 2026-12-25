package app

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/imkerbos/mxid/internal/domain/group"
	"github.com/imkerbos/mxid/internal/domain/org"
	"github.com/imkerbos/mxid/internal/domain/permission"
	"github.com/imkerbos/mxid/internal/domain/user"
	"github.com/imkerbos/mxid/pkg/authz"
	"gorm.io/gorm"
)

func seedSubjectBinding(t *testing.T, db *gorm.DB, roleID int64, kind string, subjectID int64, status int, expiresAt *time.Time) {
	t.Helper()
	if err := db.Exec(`
		INSERT INTO mxid_role_binding (id, role_id, subject_type, subject_id, expires_at, status, created_at)
		VALUES (?, ?, ?, ?, ?, ?, NOW())`, nextID(), roleID, kind, subjectID, expiresAt, status).Error; err != nil {
		t.Fatalf("seed binding: %v", err)
	}
}

func seedRoleWith(t *testing.T, db *gorm.DB, code string) int64 {
	t.Helper()
	role := seedTestRole(t, db, 1)
	res := db.Exec(`INSERT INTO mxid_role_permission (id, role_id, permission_id, created_at)
		SELECT ?, ?, id, NOW() FROM mxid_permission WHERE tenant_id = 1 AND code = ?`, nextID(), role, code)
	if res.Error != nil || res.RowsAffected != 1 {
		t.Fatalf("seed role permission %s: rows=%d err=%v", code, res.RowsAffected, res.Error)
	}
	return role
}

func grantCodes(grants []authz.Grant) []string {
	var out []string
	for _, g := range grants {
		out = append(out, g.Permissions...)
	}
	slices.Sort(out)
	return out
}

// The guard must see exactly the bindings a member would inherit. It is
// compared with EffectiveBindingsForUser, so the two filters cannot drift: a
// binding counted there and missed by the guard is a way to take a role.
func TestCarriedGrants_MatchWhatMembersInherit(t *testing.T) {
	db := openTestDB(t)
	tx := db.Begin()
	if tx.Error != nil {
		t.Fatalf("begin tx: %v", tx.Error)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	ctx := context.Background()

	// parent <- child, and a sibling whose role must not count.
	parent, child, sibling := nextID(), nextID(), nextID()
	for _, o := range []struct {
		id   int64
		path string
	}{{parent, fmt.Sprintf("p%d", parent)}, {child, fmt.Sprintf("p%d.c%d", parent, child)}, {sibling, fmt.Sprintf("p%d.s%d", parent, sibling)}} {
		if err := tx.Exec(`INSERT INTO mxid_organization (id, tenant_id, name, code, path, created_at, updated_at)
			VALUES (?, 1, ?, ?, ?, NOW(), NOW())`, o.id, o.path, fmt.Sprintf("o%d", o.id), o.path).Error; err != nil {
			t.Fatalf("seed org: %v", err)
		}
	}
	grp := nextID()
	if err := tx.Exec(`INSERT INTO mxid_user_group (id, tenant_id, name, code, type, created_at, updated_at)
		VALUES (?, 1, 'g', ?, 1, NOW(), NOW())`, grp, fmt.Sprintf("g%d", grp)).Error; err != nil {
		t.Fatalf("seed group: %v", err)
	}

	past, future := time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	for _, s := range []struct {
		kind string
		id   int64
	}{{"group", grp}, {"org", parent}} {
		seedSubjectBinding(t, tx, seedRoleWith(t, tx, "user.read"), s.kind, s.id, 1, nil)
		seedSubjectBinding(t, tx, seedRoleWith(t, tx, "user.update"), s.kind, s.id, 1, &future)
		seedSubjectBinding(t, tx, seedRoleWith(t, tx, "user.delete"), s.kind, s.id, 1, &past)
		seedSubjectBinding(t, tx, seedRoleWith(t, tx, "user.lock"), s.kind, s.id, 2, nil)
	}
	seedSubjectBinding(t, tx, seedRoleWith(t, tx, "org.delete"), "org", sibling, 1, nil)

	perm := permission.NewService(permission.NewGormRepository(tx), nil, nil, 1)
	want := []string{"user.read", "user.update"}

	inherited := func(join string, args ...any) []string {
		uid := nextID()
		seedTestUser(t, tx, 1, uid)
		if err := tx.Exec(join, append([]any{nextID(), uid}, args...)...).Error; err != nil {
			t.Fatalf("join: %v", err)
		}
		binds, err := buildAuthzProvider(tx).EffectiveBindingsForUser(ctx, 1, uid)
		if err != nil {
			t.Fatalf("effective bindings: %v", err)
		}
		var out []string
		for _, b := range binds {
			var codes []string
			if err := tx.Raw(`SELECT p.code FROM mxid_role_permission rp JOIN mxid_permission p ON p.id = rp.permission_id
				WHERE rp.role_id = ?`, b.RoleID).Scan(&codes).Error; err != nil {
				t.Fatal(err)
			}
			out = append(out, codes...)
		}
		slices.Sort(out)
		return out
	}

	got, err := perm.CarriedGrants(permission.SubjectTypeGroup)(ctx, 1, grp)
	if err != nil {
		t.Fatalf("group grants: %v", err)
	}
	if codes := grantCodes(got); !slices.Equal(codes, want) {
		t.Errorf("group carries %v, want %v", codes, want)
	}
	if codes := inherited(`INSERT INTO mxid_user_group_member (id, user_id, group_id) VALUES (?, ?, ?)`, grp); !slices.Equal(codes, want) {
		t.Errorf("group member inherits %v, want %v", codes, want)
	}

	path, err := org.NewRepository(tx).AncestorIDs(ctx, 1, child)
	if err != nil {
		t.Fatalf("ancestors: %v", err)
	}
	if len(path) != 2 || !slices.Contains(path, parent) || !slices.Contains(path, child) {
		t.Errorf("ancestors of child = %v, want itself and its parent", path)
	}
	got, err = perm.CarriedGrants(permission.SubjectTypeOrg)(ctx, 1, path...)
	if err != nil {
		t.Fatalf("org grants: %v", err)
	}
	if codes := grantCodes(got); !slices.Equal(codes, want) {
		t.Errorf("child org carries %v, want %v", codes, want)
	}
	if codes := inherited(`INSERT INTO mxid_user_org (id, user_id, org_id) VALUES (?, ?, ?)`, child); !slices.Equal(codes, want) {
		t.Errorf("child org member inherits %v, want %v", codes, want)
	}
	// A foreign tenant's caller sees nothing here, neither path nor roles.
	if ids, err := org.NewRepository(tx).AncestorIDs(ctx, 2, child); err != nil || len(ids) != 0 {
		t.Errorf("foreign tenant: ids=%v err=%v", ids, err)
	}

	if err := tx.Exec(`UPDATE mxid_user_group SET type = 2 WHERE id = ?`, grp).Error; err != nil {
		t.Fatal(err)
	}
	if dyn, err := groupIsDynamic(&group.Module{Repo: group.NewRepository(tx)})(ctx, grp); err != nil || !dyn {
		t.Errorf("groupIsDynamic = %v, %v, want true", dyn, err)
	}
}

// Why restoring a user needs its own super-admin check: the engine resolves a
// deleted super admin to nothing, while the flag is still on the row.
func TestDeletedSuperAdmin_KeepsTheFlagTheEngineCannotSee(t *testing.T) {
	db := openTestDB(t)
	tx := db.Begin()
	if tx.Error != nil {
		t.Fatalf("begin tx: %v", tx.Error)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	ctx, id := context.Background(), nextID()
	seedTestUser(t, tx, 1, id)
	if err := tx.Exec(`UPDATE mxid_user SET is_super_admin = TRUE, deleted_at = NOW() WHERE id = ?`, id).Error; err != nil {
		t.Fatal(err)
	}
	if binds, err := buildAuthzProvider(tx).EffectiveBindingsForUser(ctx, 1, id); err != nil || len(binds) != 0 {
		t.Errorf("engine: %v, %v, want no bindings", binds, err)
	}
	if u, err := user.NewGormRepository(tx).GetAnyByID(ctx, id); err != nil || !u.IsSuperAdmin {
		t.Errorf("GetAnyByID: %+v, %v, want the flag set", u, err)
	}
}
