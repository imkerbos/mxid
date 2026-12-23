package app

import (
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/imkerbos/mxid/internal/domain/user"
)

// changeBeforeNextUpdate runs sql just before the next gorm UPDATE reaches the
// database: another request committing after this one has read the row.
func (l *mailLogin) changeBeforeNextUpdate(t *testing.T, sql string) {
	t.Helper()
	done := false
	if err := l.db.Callback().Update().Before("gorm:update").Register("test:concurrent", func(tx *gorm.DB) {
		if done {
			return
		}
		done = true
		if err := tx.Session(&gorm.Session{NewDB: true}).Exec(sql).Error; err != nil {
			t.Errorf("concurrent change: %v", err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if !done {
			t.Error("no UPDATE was issued")
		}
	})
}

func (l *mailLogin) load(t *testing.T) *user.User {
	t.Helper()
	u, err := l.module.Repo.GetByID(l.ctx, extUser)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// backdate makes a bump of updated_at visible.
func (l *mailLogin) backdate(t *testing.T) time.Time {
	t.Helper()
	old := time.Now().Add(-time.Hour)
	if err := l.db.Exec("UPDATE mxid_user SET updated_at = ? WHERE id = ?", old, extUser).Error; err != nil {
		t.Fatal(err)
	}
	return old
}

const concurrentAdminChange = `UPDATE mxid_user SET phone = '13900000000', password_hash = 'new-hash', status = 3 WHERE id = 7`

func assertAdminChangeKept(t *testing.T, u *user.User) {
	t.Helper()
	if u.Phone == nil || *u.Phone != "13900000000" || u.PasswordHash != "new-hash" || u.Status != user.StatusDisabled {
		t.Errorf("concurrent change was overwritten: phone %v, hash %q, status %d", u.Phone, u.PasswordHash, u.Status)
	}
}

func TestMarkEmailVerified_WritesOnlyItsColumns(t *testing.T) {
	l := newMailLogin(t, nil)
	l.seedHolder(t, extUser, "alice", storedEmail, "13800000000", user.StatusActive)
	old := l.backdate(t)
	l.changeBeforeNextUpdate(t, concurrentAdminChange)
	if err := l.users.MarkEmailVerified(l.ctx, extUser); err != nil {
		t.Fatal(err)
	}
	u := l.load(t)
	assertAdminChangeKept(t, u)
	if !u.EmailVerified || u.EmailVerifiedAt == nil || !u.UpdatedAt.After(old) {
		t.Errorf("verified = %v at %v, updated %v", u.EmailVerified, u.EmailVerifiedAt, u.UpdatedAt)
	}
}

// Losing the race must neither bring the old address back nor vouch for the
// new one.
func TestMarkEmailVerified_AddressChangedMeanwhile(t *testing.T) {
	l := newMailLogin(t, nil)
	l.seedHolder(t, extUser, "alice", storedEmail, "", user.StatusActive)
	l.changeBeforeNextUpdate(t, `UPDATE mxid_user SET email = 'new@example.com' WHERE id = 7`)
	if err := l.users.MarkEmailVerified(l.ctx, extUser); err == nil {
		t.Error("reported success for an address that is gone")
	}
	u := l.load(t)
	if u.Email == nil || *u.Email != "new@example.com" || u.EmailVerified || u.EmailVerifiedAt != nil {
		t.Errorf("email %v, verified = %v at %v", u.Email, u.EmailVerified, u.EmailVerifiedAt)
	}
}

func TestUpdateAvatar_WritesOnlyItsColumns(t *testing.T) {
	l := newMailLogin(t, nil)
	l.seedHolder(t, extUser, "alice", storedEmail, "13800000000", user.StatusActive)
	old := l.backdate(t)
	l.changeBeforeNextUpdate(t, concurrentAdminChange+`; UPDATE mxid_user SET email = 'new@example.com' WHERE id = 7`)
	if err := l.users.UpdateAvatar(l.ctx, extUser, "data:image/png;base64,AAAA"); err != nil {
		t.Fatal(err)
	}
	u := l.load(t)
	assertAdminChangeKept(t, u)
	if u.Email == nil || *u.Email != "new@example.com" {
		t.Errorf("email = %v, want the concurrently stored one", u.Email)
	}
	if u.Avatar == nil || *u.Avatar != "data:image/png;base64,AAAA" || !u.UpdatedAt.After(old) {
		t.Errorf("avatar %v, updated %v", u.Avatar, u.UpdatedAt)
	}
}

func TestUserColumnWrites_StayInTenant(t *testing.T) {
	l := newMailLogin(t, nil)
	l.seedHolderIn(t, extTenant+1, 9, "bob", "bob@example.com", "", user.StatusActive)
	if err := l.users.UpdateAvatar(l.ctx, 9, "x"); err == nil {
		t.Error("avatar of another tenant's user was written")
	}
	if err := l.users.MarkEmailVerified(l.ctx, 9); err == nil {
		t.Error("another tenant's user was marked verified")
	}
}
