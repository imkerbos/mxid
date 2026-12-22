package externalidp

import (
	"context"
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

// auto_create is the switch an administrator throws to stop an unknown subject
// from silently becoming a local account — the safety catch during a directory
// migration. Creating an IdP with it OFF must store it OFF.
//
// It did not. The model carried a `default:true` gorm tag, and GORM treats a
// field with a default as "not supplied" when it holds the Go zero value: the
// column was dropped from the INSERT and the database default won. The admin
// turned the switch off, the row said on, and nothing anywhere reported a
// disagreement.
//
// This writes through GORM rather than inspecting the struct tag, because the
// tag is not the behaviour — the behaviour is what reaches the table.
func TestCreate_PersistsAutoCreateFalse(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := db.AutoMigrate(&ExternalIDP{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	repo := NewRepository(db)
	idp := &ExternalIDP{
		ID: 1, TenantID: 1, Type: "teams", Name: "Teams", Code: "teams",
		Config: datatypes.JSON("{}"), Status: StatusEnabled,
		AutoCreate: false,
	}
	if err := repo.Create(context.Background(), idp); err != nil {
		t.Fatalf("create: %v", err)
	}

	// Read the stored row back, not the in-memory struct: the whole defect was
	// that the two disagreed.
	var got ExternalIDP
	if err := db.First(&got, idp.ID).Error; err != nil {
		t.Fatalf("read back: %v", err)
	}
	if got.AutoCreate {
		t.Fatal("auto_create stored as true although the IdP was created with it false — an administrator who turned off automatic account creation has it on")
	}
}

// The other half: omitting the field must still default to on, which is what
// Service.Create applies. Pinned so that removing the gorm default does not
// quietly change the behaviour of a create that says nothing about the flag.
func TestCreate_PersistsAutoCreateTrue(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := db.AutoMigrate(&ExternalIDP{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	repo := NewRepository(db)
	idp := &ExternalIDP{
		ID: 2, TenantID: 1, Type: "teams", Name: "Teams", Code: "teams2",
		Config: datatypes.JSON("{}"), Status: StatusEnabled,
		AutoCreate: true,
	}
	if err := repo.Create(context.Background(), idp); err != nil {
		t.Fatalf("create: %v", err)
	}
	var got ExternalIDP
	if err := db.First(&got, idp.ID).Error; err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !got.AutoCreate {
		t.Fatal("auto_create stored as false although the IdP was created with it true")
	}
}
