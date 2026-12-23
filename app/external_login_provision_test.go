package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/imkerbos/mxid/internal/domain/user"
	"github.com/imkerbos/mxid/pkg/ee/registry"
	"github.com/imkerbos/mxid/pkg/event"
	"github.com/imkerbos/mxid/pkg/snowflake"
	"github.com/imkerbos/mxid/pkg/tenantscope"
)

const (
	extEmail = "alice@example.com"
	extPhone = "+10000000000"
)

func (x *extLogin) seedHolder(t *testing.T, id int64, username, email, phone string, status int) {
	t.Helper()
	x.seedHolderIn(t, extTenant, id, username, email, phone, status)
}

func (x *extLogin) seedHolderIn(t *testing.T, tenantID, id int64, username, email, phone string, status int) {
	t.Helper()
	now := time.Now()
	u := &user.User{
		ID: id, TenantID: tenantID, Username: username,
		PasswordHash: "x", Status: status, CreatedAt: now, UpdatedAt: now,
	}
	if email != "" {
		u.Email = &email
	}
	if phone != "" {
		u.Phone = &phone
	}
	if err := x.db.WithContext(tenantscope.WithTenant(context.Background(), tenantID)).Create(u).Error; err != nil {
		t.Fatalf("seed holder: %v", err)
	}
}

// assertRows counts the rows auto-creation writes, soft-deleted ones included.
func (x *extLogin) assertRows(t *testing.T, users, identities, details int64) {
	t.Helper()
	for _, c := range []struct {
		name  string
		model any
		want  int64
	}{{"user", &user.User{}, users}, {"identity", &user.UserIdentity{}, identities}, {"detail", &user.UserDetail{}, details}} {
		var n int64
		if err := x.db.WithContext(x.ctx).Unscoped().Model(c.model).Count(&n).Error; err != nil {
			t.Fatalf("count %s: %v", c.name, err)
		}
		if n != c.want {
			t.Errorf("%s rows = %d, want %d", c.name, n, c.want)
		}
	}
}

// newPersonInput is an identity with no binding and no username match.
func newPersonInput(email, phone string) *registry.ResolverInput {
	in := extInput("a.smith", true)
	in.Email, in.Phone = email, phone
	return in
}

// An account that may not sign in keeps its email and phone reserved.
func TestExternalLogin_NoNewAccountForContactOfRefusedAccount(t *testing.T) {
	for _, tc := range refusedStatuses {
		for _, by := range []struct{ name, email, phone string }{
			{"email", extEmail, ""},
			{"email in another case", "Alice@Example.COM", ""},
			{"phone", "", extPhone},
			{"both", extEmail, extPhone},
		} {
			t.Run(tc.name+"/"+by.name, func(t *testing.T) {
				x := newExtLogin(t)
				x.seedHolder(t, extUser, "alice", extEmail, extPhone, tc.status)
				id, _, err := x.resolve(x.ctx, newPersonInput(by.email, by.phone))
				if !errors.Is(err, user.ErrExternalUserNotLinked) || id != 0 {
					t.Errorf("resolve = (%d, %v), want the no-account refusal", id, err)
				}
				// The text can reach a browser, so it must be the one an identity
				// provider with auto_create off gives.
				if err != nil && err.Error() != user.ErrExternalUserNotLinked.Error() {
					t.Errorf("error text = %q", err)
				}
				x.assertRows(t, 1, 0, 0)
				x.assertRefusalRecorded(t, "flowtest", "login", tc.reason)
			})
		}
	}
}

// Every holder counts, not only the first one found.
func TestExternalLogin_ActiveHolderDoesNotHideRefusedOne(t *testing.T) {
	t.Run("email active, phone disabled", func(t *testing.T) {
		x := newExtLogin(t)
		x.seedHolder(t, 1, "bob", extEmail, "", user.StatusActive)
		x.seedHolder(t, extUser, "alice", "", extPhone, user.StatusDisabled)
		if _, _, err := x.resolve(x.ctx, newPersonInput(extEmail, extPhone)); !errors.Is(err, user.ErrExternalUserNotLinked) {
			t.Errorf("err = %v, want a refusal", err)
		}
		x.assertRows(t, 2, 0, 0)
	})
	t.Run("same email in two cases", func(t *testing.T) {
		x := newExtLogin(t)
		x.seedHolder(t, 1, "bob", extEmail, "", user.StatusActive)
		x.seedHolder(t, extUser, "alice", "Alice@example.com", "", user.StatusDisabled)
		if _, _, err := x.resolve(x.ctx, newPersonInput(extEmail, "")); !errors.Is(err, user.ErrExternalUserNotLinked) {
			t.Errorf("err = %v, want a refusal", err)
		}
		x.assertRows(t, 2, 0, 0)
	})
}

func TestExternalLogin_NewAccountStillCreated(t *testing.T) {
	str := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	for _, tc := range []struct {
		name                 string
		seed                 func(t *testing.T, x *extLogin)
		email, phone         string
		wantEmail, wantPhone string
		wantUsers            int64
	}{
		{"soft-deleted holder", func(t *testing.T, x *extLogin) {
			x.seedHolder(t, extUser, "alice", extEmail, extPhone, user.StatusDisabled)
			if err := x.module.Repo.Delete(x.ctx, extUser); err != nil {
				t.Fatalf("delete: %v", err)
			}
		}, extEmail, extPhone, extEmail, extPhone, 2},
		{"active holder leaves the fields blank", func(t *testing.T, x *extLogin) {
			x.seedHolder(t, extUser, "alice", extEmail, extPhone, user.StatusActive)
		}, extEmail, extPhone, "", "", 2},
		{"nothing reported", func(t *testing.T, x *extLogin) {
			x.seedHolder(t, extUser, "alice", "", "", user.StatusDisabled)
		}, "", "", "", "", 2},
		{"disabled account with other contacts", func(t *testing.T, x *extLogin) {
			x.seedHolder(t, extUser, "alice", extEmail, extPhone, user.StatusDisabled)
		}, "smith@example.com", "+10000000001", "smith@example.com", "+10000000001", 2},
		{"disabled holder in another tenant", func(t *testing.T, x *extLogin) {
			x.seedHolderIn(t, extTenant+1, extUser, "alice", extEmail, extPhone, user.StatusDisabled)
		}, extEmail, extPhone, extEmail, extPhone, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newExtLogin(t)
			tc.seed(t, x)
			id, name, err := x.resolve(x.ctx, newPersonInput(tc.email, tc.phone))
			if err != nil || id == 0 || id == extUser || name != "a.smith" {
				t.Fatalf("resolve = (%d, %q, %v), want a new account", id, name, err)
			}
			u, err := x.module.Repo.GetByID(x.ctx, id)
			if err != nil {
				t.Fatalf("load new account: %v", err)
			}
			if u.Status != user.StatusActive || str(u.Email) != tc.wantEmail || str(u.Phone) != tc.wantPhone {
				t.Errorf("new account = status %d email %q phone %q", u.Status, str(u.Email), str(u.Phone))
			}
			x.assertRows(t, tc.wantUsers, 1, 1)
			if n := len(x.records(t)); n != 0 {
				t.Errorf("an allowed sign-in recorded %d refusals", n)
			}
		})
	}
}

func TestExternalLogin_AutoCreateOffDoesNotLookAtContacts(t *testing.T) {
	x := newExtLogin(t)
	x.seedHolder(t, extUser, "alice", extEmail, extPhone, user.StatusDisabled)
	in := newPersonInput(extEmail, extPhone)
	in.AutoCreate = false
	if _, _, err := x.resolve(x.ctx, in); !errors.Is(err, user.ErrExternalUserNotLinked) {
		t.Errorf("err = %v, want ErrExternalUserNotLinked", err)
	}
	x.assertRows(t, 1, 0, 0)
	if n := len(x.records(t)); n != 0 {
		t.Errorf("recorded %d refusals", n)
	}
}

// brokenLookup fails the holder lookups it has an error for.
type brokenLookup struct {
	user.Repository
	emailErr, phoneErr error
}

func (r brokenLookup) FindByEmailFold(ctx context.Context, tenantID int64, email string, limit int) ([]*user.User, error) {
	if r.emailErr != nil {
		return nil, r.emailErr
	}
	return r.Repository.FindByEmailFold(ctx, tenantID, email, limit)
}

func (r brokenLookup) GetByPhone(ctx context.Context, tenantID int64, phone string) (*user.User, error) {
	if r.phoneErr != nil {
		return nil, r.phoneErr
	}
	return r.Repository.GetByPhone(ctx, tenantID, phone)
}

// Not knowing who holds the email or phone, or that account's status, refuses.
func TestExternalLogin_UnreadableHolderIsRefused(t *testing.T) {
	down := errors.New("database is down")
	for _, tc := range []struct {
		name               string
		emailErr, phoneErr error
		statusErr          error
	}{
		{"email lookup", down, nil, nil},
		{"phone lookup", nil, down, nil},
		{"holder status", nil, nil, down},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newExtLogin(t)
			x.seedHolder(t, extUser, "alice", extEmail, extPhone, user.StatusActive)
			idGen, err := snowflake.New(2)
			if err != nil {
				t.Fatalf("snowflake: %v", err)
			}
			x.module.Service = user.NewService(brokenLookup{x.module.Repo, tc.emailErr, tc.phoneErr},
				idGen, event.NewBus(zap.NewNop()), nil, nil, "")
			x.statusErr = tc.statusErr
			if id, _, err := x.resolve(x.ctx, newPersonInput(extEmail, extPhone)); err == nil || id != 0 {
				t.Errorf("resolve = (%d, %v), want a refusal", id, err)
			}
			x.assertRows(t, 1, 0, 0)
		})
	}
}
