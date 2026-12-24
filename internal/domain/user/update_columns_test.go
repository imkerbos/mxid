package user

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.uber.org/zap"
	"gorm.io/gorm"

	"github.com/imkerbos/mxid/internal/bootstrap"
	"github.com/imkerbos/mxid/pkg/event"
)

// beforeNextUpdate runs sql just before the next gorm UPDATE reaches the
// database: another request committing after this one has read the row.
func (c *emailCase) beforeNextUpdate(t *testing.T, sql string) {
	t.Helper()
	done := false
	if err := c.db.Callback().Update().Before("gorm:update").Register("test:concurrent", func(tx *gorm.DB) {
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

func (c *emailCase) row(t *testing.T) *User {
	t.Helper()
	var u User
	if err := c.db.Unscoped().First(&u, 10).Error; err != nil {
		t.Fatal(err)
	}
	return &u
}

func ptr[T any](v T) *T { return &v }

func TestUpdate_LeavesOtherColumnsAlone(t *testing.T) {
	const concurrent = `UPDATE mxid_user SET phone = '13900000000', password_hash = 'new-hash', must_change_pwd = true,
		is_super_admin = true, status = 3, avatar = 'theirs', last_login_ip = '192.0.2.1' WHERE id = 10`
	for name, req := range map[string]*UpdateUserRequest{
		"one field": {DisplayName: ptr("Alice")},
		// A form sends back everything it was opened with. That is no wish to
		// undo what somebody else has changed since.
		"unchanged fields resent": {DisplayName: ptr("Alice"), Email: ptr("Alice@Example.com"), Phone: ptr("13800000000"), Avatar: ptr("mine"), Status: ptr(StatusActive)},
	} {
		t.Run(name, func(t *testing.T) {
			c := newEmailCase(t)
			if err := c.db.Exec(`UPDATE mxid_user SET phone = '13800000000', avatar = 'mine' WHERE id = 10`).Error; err != nil {
				t.Fatal(err)
			}
			c.beforeNextUpdate(t, concurrent)
			if _, err := c.svc.Update(context.Background(), 10, 1, req); err != nil {
				t.Fatal(err)
			}
			u := c.row(t)
			if *u.Phone != "13900000000" || u.PasswordHash != "new-hash" || !u.MustChangePwd || !u.IsSuperAdmin ||
				u.Status != 3 || *u.Avatar != "theirs" || u.LastLoginIP == nil {
				t.Errorf("a concurrent change was overwritten: %+v", u)
			}
			if u.DisplayName == nil || *u.DisplayName != "Alice" {
				t.Errorf("display name = %v", u.DisplayName)
			}
		})
	}
}

func TestUpdate_WritesWhatWasAsked(t *testing.T) {
	c := newEmailCase(t)
	bus := event.NewBus(zap.NewNop())
	events := make(chan event.Event, 1)
	bus.Subscribe(event.UserUpdated, func(_ context.Context, e event.Event) { events <- e })
	svc := NewService(c.repo, nil, bus, &bootstrap.SecurityConfig{}, nil, "")
	old := time.Now().Add(-time.Hour)
	if err := c.db.Exec(`UPDATE mxid_user SET email_verified = true, email_verified_at = ?, updated_at = ? WHERE id = 10`, old, old).Error; err != nil {
		t.Fatal(err)
	}

	// A new case is the same address, still verified.
	if _, err := svc.Update(context.Background(), 10, 1, &UpdateUserRequest{Email: ptr("alice@example.com")}); err != nil {
		t.Fatal(err)
	}
	if u := c.row(t); *u.Email != "alice@example.com" || !u.EmailVerified || u.EmailVerifiedAt == nil {
		t.Errorf("after a change of case: %q verified %v at %v", *u.Email, u.EmailVerified, u.EmailVerifiedAt)
	}
	<-events

	got, err := svc.Update(context.Background(), 10, 1, &UpdateUserRequest{
		Email: ptr("new@example.com"), Phone: ptr("13800000000"), DisplayName: ptr("Alice"), Avatar: ptr("pic"), Status: ptr(StatusDisabled),
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, u := range map[string]*User{"stored": c.row(t), "returned": got} {
		if *u.Email != "new@example.com" || u.EmailVerified || u.EmailVerifiedAt != nil || *u.Phone != "13800000000" ||
			*u.DisplayName != "Alice" || *u.Avatar != "pic" || u.Status != StatusDisabled || !u.UpdatedAt.After(old) {
			t.Errorf("%s: %+v", name, u)
		}
	}
	if e := <-events; e.Payload.(map[string]any)["user_id"] != int64(10) {
		t.Errorf("event = %+v", e)
	}

	// "" clears the display name and the picture, and is ignored for the rest.
	if _, err := svc.Update(context.Background(), 10, 1, &UpdateUserRequest{
		Email: ptr(""), Phone: ptr(""), DisplayName: ptr(""), Avatar: ptr(""),
	}); err != nil {
		t.Fatal(err)
	}
	if u := c.row(t); *u.Email != "new@example.com" || *u.Phone != "13800000000" || *u.DisplayName != "" || *u.Avatar != "" {
		t.Errorf("after blanks: %+v", u)
	}
}

// The flag describes the address in the same row, so the two are written together.
func TestUpdate_VerifiedFlagFollowsTheAddress(t *testing.T) {
	c := newEmailCase(t)
	c.beforeNextUpdate(t, `UPDATE mxid_user SET email = 'other@example.com', email_verified = true, email_verified_at = CURRENT_TIMESTAMP WHERE id = 10`)
	if _, err := c.svc.Update(context.Background(), 10, 1, &UpdateUserRequest{Email: ptr("alice@example.com")}); err != nil {
		t.Fatal(err)
	}
	if u := c.row(t); *u.Email != "alice@example.com" || u.EmailVerified || u.EmailVerifiedAt != nil {
		t.Errorf("%q verified %v at %v: nobody proved that one", *u.Email, u.EmailVerified, u.EmailVerifiedAt)
	}
}

func TestUpdate_AccountGoneMeanwhile(t *testing.T) {
	c := newEmailCase(t)
	c.beforeNextUpdate(t, `UPDATE mxid_user SET deleted_at = CURRENT_TIMESTAMP WHERE id = 10`)
	if _, err := c.svc.Update(context.Background(), 10, 1, &UpdateUserRequest{DisplayName: ptr("Alice")}); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("soft-deleted: err = %v, want ErrUserNotFound", err)
	}
	if u := c.row(t); !u.DeletedAt.Valid || u.DisplayName != nil {
		t.Errorf("a deleted account was written: deleted %v, name %v", u.DeletedAt, u.DisplayName)
	}

	c = newEmailCase(t)
	c.beforeNextUpdate(t, `DELETE FROM mxid_user WHERE id = 10`)
	if _, err := c.svc.Update(context.Background(), 10, 1, &UpdateUserRequest{DisplayName: ptr("Alice")}); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("removed: err = %v, want ErrUserNotFound", err)
	}
	var n int64
	if err := c.db.Unscoped().Model(&User{}).Count(&n).Error; err != nil || n != 0 {
		t.Errorf("a removed account was inserted again: %d rows, %v", n, err)
	}
}
