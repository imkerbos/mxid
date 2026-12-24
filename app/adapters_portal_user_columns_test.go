package app

import (
	"errors"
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

func TestUpdateProfile_WritesOnlyChangedColumns(t *testing.T) {
	const concurrent = `UPDATE mxid_user SET phone = '13900000000', email = 'new@example.com', email_verified = true, password_hash = 'new-hash', status = 3 WHERE id = 7`
	l := newMailLogin(t, nil)
	l.seedHolder(t, extUser, "alice", storedEmail, "13800000000", user.StatusActive)
	old := l.backdate(t)
	l.changeBeforeNextUpdate(t, concurrent)
	// The form sends phone and address back as it was opened with them.
	if err := l.users.UpdateProfile(l.ctx, extUser, "Alice", "13800000000", storedEmail); err != nil {
		t.Fatal(err)
	}
	u := l.load(t)
	assertAdminChangeKept(t, u)
	if u.Email == nil || *u.Email != "new@example.com" || !u.EmailVerified {
		t.Errorf("concurrent address was overwritten: %v verified %v", u.Email, u.EmailVerified)
	}
	if u.DisplayName == nil || *u.DisplayName != "Alice" || !u.UpdatedAt.After(old) {
		t.Errorf("name %v, updated %v", u.DisplayName, u.UpdatedAt)
	}
}

func TestUpdateProfile_WritesWhatWasAsked(t *testing.T) {
	l := newMailLogin(t, nil)
	l.seedHolder(t, extUser, "alice", storedEmail, "13800000000", user.StatusActive)
	if err := l.users.MarkEmailVerified(l.ctx, extUser); err != nil {
		t.Fatal(err)
	}
	if err := l.users.UpdateProfile(l.ctx, extUser, "Alice", "13700000000", "new@example.com"); err != nil {
		t.Fatal(err)
	}
	u := l.load(t)
	if *u.DisplayName != "Alice" || *u.Phone != "13700000000" || *u.Email != "new@example.com" || u.EmailVerified || u.EmailVerifiedAt != nil {
		t.Errorf("%+v", u)
	}
	// Blank clears phone and address, and leaves the name.
	if err := l.users.UpdateProfile(l.ctx, extUser, "", "", ""); err != nil {
		t.Fatal(err)
	}
	if u := l.load(t); *u.DisplayName != "Alice" || u.Phone != nil || u.Email != nil {
		t.Errorf("after blanks: name %v, phone %v, email %v", u.DisplayName, u.Phone, u.Email)
	}
}

func TestUpdateProfile_AccountGoneMeanwhile(t *testing.T) {
	l := newMailLogin(t, nil)
	l.seedHolder(t, extUser, "alice", storedEmail, "", user.StatusActive)
	l.changeBeforeNextUpdate(t, `UPDATE mxid_user SET deleted_at = CURRENT_TIMESTAMP WHERE id = 7`)
	if err := l.users.UpdateProfile(l.ctx, extUser, "Alice", "", storedEmail); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Errorf("err = %v, want not found", err)
	}
	var live int64
	if err := l.db.WithContext(l.ctx).Model(&user.User{}).Where("id = ?", extUser).Count(&live).Error; err != nil || live != 0 {
		t.Errorf("the deleted account is back: %d live, %v", live, err)
	}
}
