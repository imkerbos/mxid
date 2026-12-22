package user

// Restoring a soft-deleted user adds a user, so it has to pass the same license
// gate as creating one. It did not, which made delete-then-restore a way past
// the cap.

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRestoreUserHonoursLicenseQuota(t *testing.T) {
	svc, repo, db := newDeleteCascadeTestService(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if err := db.Create(&User{ID: 1, TenantID: 1, Username: "dana-1", PasswordHash: "x", CreatedAt: now, UpdatedAt: now}).Error; err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := repo.Delete(ctx, 1); err != nil {
		t.Fatalf("soft delete: %v", err)
	}
	isLive := func() bool {
		var n int64
		if err := db.Model(&User{}).Where("id = ?", 1).Count(&n).Error; err != nil {
			t.Fatalf("count: %v", err)
		}
		return n == 1
	}

	t.Run("refused when the quota is exhausted", func(t *testing.T) {
		svc.SetLicenseQuotaCheck(func(context.Context, int64) error { return ErrLicenseQuotaExceeded })
		if err := svc.RestoreUser(ctx, 1); !errors.Is(err, ErrLicenseQuotaExceeded) {
			t.Fatalf("err = %v, want ErrLicenseQuotaExceeded", err)
		}
		if isLive() {
			t.Fatal("the user was restored despite the quota refusal")
		}
	})
	t.Run("refused when the quota check itself fails", func(t *testing.T) {
		boom := errors.New("count failed")
		svc.SetLicenseQuotaCheck(func(context.Context, int64) error { return boom })
		if err := svc.RestoreUser(ctx, 1); !errors.Is(err, boom) {
			t.Fatalf("err = %v, want the check's error", err)
		}
		if isLive() {
			t.Fatal("the user was restored despite a failed quota check")
		}
	})
	t.Run("allowed when there is room", func(t *testing.T) {
		svc.SetLicenseQuotaCheck(func(context.Context, int64) error { return nil })
		if err := svc.RestoreUser(ctx, 1); err != nil {
			t.Fatalf("restore: %v", err)
		}
		if !isLive() {
			t.Fatal("the user was not restored")
		}
	})
}
