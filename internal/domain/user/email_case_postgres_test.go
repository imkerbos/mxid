package user

// Postgres-only: sqlite cannot run the migration. Skipped unless MXID_E2E_DSN
// points at a throwaway database. Everything happens in a schema of its own
// inside one transaction that is rolled back, so it leaves nothing behind and
// cannot reach the real mxid_user.

import (
	"os"
	"slices"
	"strings"
	"testing"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"github.com/imkerbos/mxid/pkg/dberr"
)

func TestZZ_EmailCaseMigration_Postgres(t *testing.T) {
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
	t.Cleanup(func() { _ = sqlDB.Close() })
	tx := db.Begin()
	if tx.Error != nil {
		t.Fatal(tx.Error)
	}
	defer tx.Rollback()

	// try runs sql in a savepoint, so a refusal does not end the transaction.
	try := func(sql string) error {
		return tx.Transaction(func(sp *gorm.DB) error { return sp.Exec(sql).Error })
	}
	must := func(sql string) {
		t.Helper()
		if err := try(sql); err != nil {
			t.Fatalf("%v\n%s", err, sql)
		}
	}
	file := func(name string) string {
		t.Helper()
		b, err := os.ReadFile("../../../migrations/000076_email_case_insensitive_unique." + name + ".sql")
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	up, down := file("up"), file("down")
	wantIndexes := func(want ...string) {
		t.Helper()
		var got []string
		if err := tx.Raw(`SELECT indexname FROM pg_indexes WHERE schemaname = 'email_case_test' ORDER BY 1`).
			Scan(&got).Error; err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("indexes = %v, want %v", got, want)
		}
	}
	const oldIndex, newIndex = "idx_user_tenant_email", "uq_mxid_user_tenant_email_lower"

	must(`CREATE SCHEMA email_case_test`)
	must(`SET LOCAL search_path TO email_case_test`)
	must(`CREATE TABLE mxid_user (id BIGINT NOT NULL, tenant_id BIGINT NOT NULL, email VARCHAR(256), deleted_at TIMESTAMPTZ)`)
	must(`CREATE UNIQUE INDEX idx_user_tenant_email ON mxid_user(tenant_id, email) WHERE email IS NOT NULL AND deleted_at IS NULL`)
	must(`INSERT INTO mxid_user VALUES
		(1, 10, 'Alice@Example.com', NULL), (2, 10, 'alice@example.com', NULL),
		(3, 10, 'bob@example.com',   NULL), (4, 10, 'BOB@example.com',   NULL),
		(5, 20, 'alice@example.com', NULL), (6, 10, 'ALICE@example.com', now()),
		(7, 10, NULL, NULL), (8, 10, NULL, NULL)`)

	err = try(up)
	if err == nil {
		t.Fatal("migrated over duplicate addresses")
	}
	if msg := err.Error(); !strings.Contains(msg, "2 email address(es)") || !strings.Contains(msg, "{1,2} {3,4}.") ||
		strings.Contains(strings.ToLower(msg), "example.com") {
		t.Fatalf("message = %s", msg)
	}
	wantIndexes(oldIndex)

	must(`UPDATE mxid_user SET email = NULL WHERE id IN (2, 4)`)
	must(up)
	must(up)
	wantIndexes(newIndex)
	if err := try(`INSERT INTO mxid_user VALUES (9, 10, 'aLICE@example.com', NULL)`); !dberr.IsUniqueViolationOn(err, newIndex) {
		t.Fatalf("a case variant was not refused: %v", err)
	}
	must(`INSERT INTO mxid_user VALUES (9, 10, 'aLICE@example.com', now()), (10, 30, 'alice@example.com', NULL), (11, 10, NULL, NULL)`)

	must(down)
	must(down)
	wantIndexes(oldIndex)
	must(`INSERT INTO mxid_user VALUES (12, 10, 'aLICE@example.com', NULL)`)
}
