package resourceserver

// Postgres-only: ReferencingApps is a JSONB containment query that sqlite
// cannot run. Skipped unless MXID_E2E_DSN points at a throwaway database. It
// only touches session temp tables, so it leaves nothing behind.

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"github.com/imkerbos/mxid/pkg/dberr"
)

func TestZZ_ReferencingApps_Postgres(t *testing.T) {
	dsn := os.Getenv("MXID_E2E_DSN")
	if dsn == "" {
		t.Skip("MXID_E2E_DSN not set")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	// Temp tables live on one connection.
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })

	if err := db.Exec(`CREATE TEMP TABLE mxid_app (
		name TEXT NOT NULL, tenant_id BIGINT, protocol TEXT NOT NULL,
		protocol_config JSONB NOT NULL DEFAULT '{}', deleted_at TIMESTAMPTZ)`).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`INSERT INTO mxid_app (name, tenant_id, protocol, protocol_config, deleted_at) VALUES
		('uses-7',        10, 'oidc', '{"resource_server_ids":["7","8"]}', NULL),
		('uses-8',        10, 'oidc', '{"resource_server_ids":["8"]}',     NULL),
		('number-7',      10, 'oidc', '{"resource_server_ids":[7]}',       NULL),
		('deleted-7',     10, 'oidc', '{"resource_server_ids":["7"]}',     now()),
		('other-tenant',  20, 'oidc', '{"resource_server_ids":["7"]}',     NULL),
		('saml-7',        10, 'saml', '{"resource_server_ids":["7"]}',     NULL),
		('no-allowlist',  10, 'oidc', '{}',                                NULL),
		('prefix-77',     10, 'oidc', '{"resource_server_ids":["77"]}',    NULL),
		('exchanges-7',   10, 'oidc', '{"resource_server_ids":["8"],"exchange_subject_resource_ids":["7"]}', NULL),
		('exchanges-77',  10, 'oidc', '{"exchange_subject_resource_ids":["77"]}', NULL)`).Error; err != nil {
		t.Fatal(err)
	}

	got, err := NewRepository(db).ReferencingApps(context.Background(), 10, 7)
	if err != nil {
		t.Fatal(err)
	}
	// number-7 is not matched: ids are stored as strings, and the app
	// validator refuses numbers, so such a row cannot be saved.
	if want := []string{"exchanges-7", "uses-7"}; !slices.Equal(got, want) {
		t.Fatalf("ReferencingApps(10, 7) = %v, want %v", got, want)
	}
}

// Runs the real migration DDL into temp tables, so the constraint name the
// service maps to ErrScopeTaken is the one Postgres actually reports.
func TestZZ_Scopes_Postgres(t *testing.T) {
	dsn := os.Getenv("MXID_E2E_DSN")
	if dsn == "" {
		t.Skip("MXID_E2E_DSN not set")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })
	for _, f := range []string{"000072_oidc_resource_server.up.sql", "000073_oidc_resource_server_scope.up.sql"} {
		ddl, err := os.ReadFile("../../../migrations/" + f)
		if err != nil {
			t.Fatal(err)
		}
		temp := strings.ReplaceAll(string(ddl), "CREATE TABLE IF NOT EXISTS", "CREATE TEMP TABLE")
		if err := db.Exec(temp).Error; err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}

	ctx := context.Background()
	repo := NewRepository(db)
	now := time.Now()
	desc := func(s string) *string { return &s }
	a := &ResourceServer{ID: 1, TenantID: 10, Identifier: "https://a.example.com/mcp", Name: "A", Status: StatusEnabled, CreatedAt: now, UpdatedAt: now}
	sc := func(id, server int64, name string, d *string) *Scope {
		return &Scope{ID: id, TenantID: 10, ResourceServerID: server, Name: name, Description: d, CreatedAt: now, UpdatedAt: now}
	}
	if err := repo.Create(ctx, a, []*Scope{sc(11, 1, "a:read", nil), sc(12, 1, "a:write", desc("old"))}); err != nil {
		t.Fatal(err)
	}
	if err := repo.Update(ctx, a, []*Scope{sc(21, 1, "a:write", desc("new")), sc(22, 1, "a:admin", nil)}, true); err != nil {
		t.Fatal(err)
	}
	got, err := repo.Scopes(ctx, 10, []int64{1})
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]*Scope{}
	for _, s := range got {
		names[s.Name] = s
	}
	if len(got) != 2 || names["a:admin"] == nil || names["a:write"] == nil {
		t.Fatalf("after replace = %+v", got)
	}
	// Kept rows are updated in place, not re-created.
	if w := names["a:write"]; w.ID != 12 || deref(w.Description) != "new" {
		t.Fatalf("a:write = id %d desc %q, want id 12 desc new", w.ID, deref(w.Description))
	}

	b := &ResourceServer{ID: 2, TenantID: 10, Identifier: "https://b.example.com/mcp", Name: "B", Status: StatusEnabled, CreatedAt: now, UpdatedAt: now}
	err = repo.Create(ctx, b, []*Scope{sc(31, 2, "a:admin", nil)})
	if !dberr.IsUniqueViolationOn(err, scopeNameConstraint) {
		t.Fatalf("taken name = %v, want violation of %s", err, scopeNameConstraint)
	}
	// The failed create rolled back whole: no server row either.
	if rows, _ := repo.ByIDs(ctx, []int64{2}); len(rows) != 0 {
		t.Fatal("server row survived a failed scope insert")
	}
	dupIdent := &ResourceServer{ID: 3, TenantID: 10, Identifier: a.Identifier, Name: "dup", Status: StatusEnabled, CreatedAt: now, UpdatedAt: now}
	if err := repo.Create(ctx, dupIdent, nil); err == nil || dberr.IsUniqueViolationOn(err, scopeNameConstraint) {
		t.Fatalf("duplicate identifier = %v, want a violation not on the scope constraint", err)
	}

	if err := repo.Delete(ctx, 1, 10); err != nil {
		t.Fatal(err)
	}
	if left, _ := repo.ScopesByServerIDs(ctx, []int64{1}); len(left) != 0 {
		t.Fatalf("scopes left after delete: %+v", left)
	}
}
