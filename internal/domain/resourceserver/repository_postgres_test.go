package resourceserver

// Postgres-only: ReferencingApps is a JSONB containment query that sqlite
// cannot run. Skipped unless MXID_E2E_DSN points at a throwaway database. It
// only touches session temp tables, so it leaves nothing behind.

import (
	"context"
	"os"
	"slices"
	"testing"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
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
		('prefix-77',     10, 'oidc', '{"resource_server_ids":["77"]}',    NULL)`).Error; err != nil {
		t.Fatal(err)
	}

	got, err := NewRepository(db).ReferencingApps(context.Background(), 10, 7)
	if err != nil {
		t.Fatal(err)
	}
	// number-7 is not matched: ids are stored as strings, and the app
	// validator refuses numbers, so such a row cannot be saved.
	if want := []string{"uses-7"}; !slices.Equal(got, want) {
		t.Fatalf("ReferencingApps(10, 7) = %v, want %v", got, want)
	}
}
