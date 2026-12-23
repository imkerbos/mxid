package user

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"go.uber.org/zap"
	"gorm.io/gorm"

	"github.com/imkerbos/mxid/internal/bootstrap"
	"github.com/imkerbos/mxid/pkg/dberr"
	"github.com/imkerbos/mxid/pkg/event"
	"github.com/imkerbos/mxid/pkg/snowflake"
)

type emailCase struct {
	db   *gorm.DB
	repo Repository
	svc  *Service
}

// newEmailCase holds one user, id 10, with the address Alice@Example.com. The
// tables carry no email index, so only the code under test can refuse a write.
func newEmailCase(t *testing.T) *emailCase {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := db.AutoMigrate(&User{}, &UserDetail{}, &UserPasswordHistory{}, &UserIdentity{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	idGen, err := snowflake.New(1)
	if err != nil {
		t.Fatalf("snowflake: %v", err)
	}
	repo := NewGormRepository(db)
	c := &emailCase{db: db, repo: repo, svc: NewService(repo, idGen, event.NewBus(zap.NewNop()), &bootstrap.SecurityConfig{}, nil, "")}
	c.seed(t, 10, 1, "alice", "Alice@Example.com")
	return c
}

func (c *emailCase) seed(t *testing.T, id, tenantID int64, username, email string) {
	t.Helper()
	now := time.Now().UTC()
	if err := c.db.Create(&User{
		ID: id, TenantID: tenantID, Username: username, Email: &email, PasswordHash: "x",
		Status: StatusActive, CreatedAt: now, UpdatedAt: now,
	}).Error; err != nil {
		t.Fatalf("seed: %v", err)
	}
}

func (c *emailCase) email(t *testing.T, id int64) string {
	t.Helper()
	u, err := c.repo.GetByID(context.Background(), id)
	if err != nil {
		t.Fatalf("load %d: %v", id, err)
	}
	if u.Email == nil {
		return ""
	}
	return *u.Email
}

func TestGetByEmail_IsCaseInsensitive(t *testing.T) {
	c := newEmailCase(t)
	c.seed(t, 20, 2, "alice", "alice@example.com")
	for _, typed := range []string{"Alice@Example.com", "alice@example.com", "ALICE@EXAMPLE.COM"} {
		u, err := c.repo.GetByEmail(context.Background(), 1, typed)
		if err != nil {
			t.Errorf("GetByEmail(%q): %v", typed, err)
		} else if u.ID != 10 {
			t.Errorf("GetByEmail(%q) = user %d, want 10", typed, u.ID)
		}
	}
	if _, err := c.repo.GetByEmail(context.Background(), 3, "alice@example.com"); !dberr.IsNotFound(err) {
		t.Errorf("another tenant's address: err = %v, want not found", err)
	}
}

// Not even the row whose case matches exactly is preferred.
func TestGetByEmail_RefusesAmbiguousAddress(t *testing.T) {
	c := newEmailCase(t)
	c.seed(t, 11, 1, "bob", "alice@example.com")
	for _, typed := range []string{"Alice@Example.com", "alice@example.com"} {
		u, err := c.repo.GetByEmail(context.Background(), 1, typed)
		if u != nil || err == nil {
			t.Fatalf("GetByEmail(%q) = (%+v, %v), want a refusal", typed, u, err)
		}
		if dberr.IsNotFound(err) {
			t.Error("ambiguous reads as not found: a caller would take the address for free")
		}
		if strings.Contains(strings.ToLower(err.Error()), "alice@") {
			t.Errorf("the error carries the address: %v", err)
		}
	}
	// One live holder left, so the address identifies somebody again.
	if err := c.repo.Delete(context.Background(), 11); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if u, err := c.repo.GetByEmail(context.Background(), 1, "alice@example.com"); err != nil || u.ID != 10 {
		t.Errorf("after delete = (%+v, %v), want user 10", u, err)
	}
}

func TestCreate_RefusesCaseVariantEmail(t *testing.T) {
	c := newEmailCase(t)
	email := "alice@example.COM"
	req := &CreateUserRequest{Username: "bob", Email: &email, Password: "Sup3rSecret!"}
	if _, err := c.svc.Create(context.Background(), 1, req); !errors.Is(err, ErrEmailExists) {
		t.Errorf("err = %v, want ErrEmailExists", err)
	}
	u, err := c.svc.Create(context.Background(), 2, req)
	if err != nil {
		t.Fatalf("another tenant: %v", err)
	}
	if got := c.email(t, u.ID); got != email {
		t.Errorf("stored %q, want the case that was typed", got)
	}
}

func TestUpdate_EmailCase(t *testing.T) {
	c := newEmailCase(t)
	c.seed(t, 11, 1, "bob", "bob@example.com")
	ctx := context.Background()

	taken := "alice@example.com"
	if _, err := c.svc.Update(ctx, 11, 1, &UpdateUserRequest{Email: &taken}); !errors.Is(err, ErrEmailExists) {
		t.Errorf("someone else's address: err = %v, want ErrEmailExists", err)
	}
	if got := c.email(t, 11); got != "bob@example.com" {
		t.Errorf("a refused update stored %q", got)
	}

	own := "Bob@Example.com"
	if _, err := c.svc.Update(ctx, 11, 1, &UpdateUserRequest{Email: &own}); err != nil {
		t.Errorf("new case for the user's own address: %v", err)
	}
	if got := c.email(t, 11); got != own {
		t.Errorf("stored %q, want %q", got, own)
	}

	// The user's own row must not hide a second holder of the address.
	c.seed(t, 12, 1, "carol", "BOB@example.com")
	other := "bob@Example.com"
	if _, err := c.svc.Update(ctx, 11, 1, &UpdateUserRequest{Email: &other}); !errors.Is(err, ErrEmailExists) {
		t.Errorf("own address, also held by someone else: err = %v, want ErrEmailExists", err)
	}
}

func TestRestoreUser_RefusesWhenEmailWasReused(t *testing.T) {
	c := newEmailCase(t)
	ctx := context.Background()
	if err := c.repo.Delete(ctx, 10); err != nil {
		t.Fatalf("delete: %v", err)
	}
	c.seed(t, 11, 1, "bob", "alice@example.com")
	if err := c.svc.RestoreUser(ctx, 10); !errors.Is(err, ErrEmailExists) {
		t.Errorf("err = %v, want ErrEmailExists", err)
	}
	if _, err := c.repo.GetByID(ctx, 10); !dberr.IsNotFound(err) {
		t.Errorf("a refused restore left the account live (%v)", err)
	}

	if err := c.repo.Delete(ctx, 11); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := c.svc.RestoreUser(ctx, 10); err != nil {
		t.Errorf("restore with the address free: %v", err)
	}
	if err := c.svc.RestoreUser(ctx, 99); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("unknown user: err = %v, want ErrUserNotFound", err)
	}
}

type brokenEmailLookup struct{ Repository }

func (brokenEmailLookup) FindByEmailFold(context.Context, int64, string, int) ([]*User, error) {
	return nil, errors.New("database is down")
}

// Not knowing whether an address is free is not the same as it being free.
func TestEmailWrites_RefusedWhenLookupFails(t *testing.T) {
	c := newEmailCase(t)
	c.seed(t, 11, 1, "bob", "bob@example.com")
	ctx := context.Background()
	if err := c.repo.Delete(ctx, 10); err != nil {
		t.Fatalf("delete: %v", err)
	}
	c.svc.repo = brokenEmailLookup{c.repo}

	email := "carol@example.com"
	if _, err := c.svc.Create(ctx, 1, &CreateUserRequest{Username: "carol", Email: &email, Password: "Sup3rSecret!"}); err == nil {
		t.Error("create went through")
	}
	if _, err := c.svc.Update(ctx, 11, 1, &UpdateUserRequest{Email: &email}); err == nil {
		t.Error("update went through")
	}
	if err := c.svc.RestoreUser(ctx, 10); err == nil {
		t.Error("restore went through")
	}
}
