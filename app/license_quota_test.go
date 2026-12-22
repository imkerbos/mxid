package app

// The user-count gate. A count that fails used to allow the create, so a
// database error at that moment meant "no limit".

import (
	"context"
	"errors"
	"testing"

	"github.com/imkerbos/mxid/internal/domain/user"
	"github.com/imkerbos/mxid/pkg/ee/license"
	"github.com/imkerbos/mxid/pkg/tenantscope"
)

func TestLicenseQuotaCheck(t *testing.T) {
	// An active EE license with MaxUsers is the only capped case. The app
	// package cannot build one, so the cap is injected.
	const limit = 50
	capIs := func(n int) func() int { return func() int { return n } }
	countIs := func(n int64) func(context.Context) (int64, error) {
		return func(context.Context) (int64, error) { return n, nil }
	}

	t.Run("under the cap is allowed", func(t *testing.T) {
		if err := licenseQuotaCheck(capIs(limit), countIs(limit-1))(context.Background(), 1); err != nil {
			t.Fatalf("err = %v, want nil", err)
		}
	})
	t.Run("at the cap is refused", func(t *testing.T) {
		err := licenseQuotaCheck(capIs(limit), countIs(limit))(context.Background(), 1)
		if !errors.Is(err, user.ErrLicenseQuotaExceeded) {
			t.Fatalf("err = %v, want ErrLicenseQuotaExceeded", err)
		}
	})
	t.Run("cap 0 is unlimited and skips the count", func(t *testing.T) {
		called := false
		check := licenseQuotaCheck(capIs(0), func(context.Context) (int64, error) {
			called = true
			return 1_000_000, nil
		})
		if err := check(context.Background(), 1); err != nil {
			t.Fatalf("err = %v, want nil", err)
		}
		if called {
			t.Fatal("counted users with no cap in force")
		}
	})
	// The license can be replaced or lapse while the process runs, so the
	// cap must be read per call, not captured when the gate is built.
	t.Run("the cap is read on every call", func(t *testing.T) {
		current := 0
		check := licenseQuotaCheck(func() int { return current }, countIs(limit))
		if err := check(context.Background(), 1); err != nil {
			t.Fatalf("unlimited: err = %v, want nil", err)
		}
		current = limit
		if err := check(context.Background(), 1); !errors.Is(err, user.ErrLicenseQuotaExceeded) {
			t.Fatalf("after a cap appeared: err = %v, want ErrLicenseQuotaExceeded", err)
		}
	})
	t.Run("a failed count refuses instead of allowing", func(t *testing.T) {
		boom := errors.New("db down")
		err := licenseQuotaCheck(capIs(limit), func(context.Context) (int64, error) { return 0, boom })(context.Background(), 1)
		if err == nil {
			t.Fatal("a failed count allowed the create")
		}
		if !errors.Is(err, boom) {
			t.Fatalf("err = %v, want it to wrap the count error", err)
		}
		// Not the quota error: the caller must see a server fault, not "buy a
		// bigger license".
		if errors.Is(err, user.ErrLicenseQuotaExceeded) {
			t.Fatal("a count failure was reported as quota exceeded")
		}
	})
	// The count is platform-wide. Without the escape the isolation plugin
	// narrows it to one tenant and every tenant gets the license's full cap.
	t.Run("the count runs cross-tenant", func(t *testing.T) {
		var crossTenant bool
		check := licenseQuotaCheck(capIs(limit), func(ctx context.Context) (int64, error) {
			s, _ := tenantscope.From(ctx)
			crossTenant = s.CrossTenant
			return 0, nil
		})
		if err := check(tenantscope.WithTenant(context.Background(), 7), 7); err != nil {
			t.Fatalf("err = %v", err)
		}
		if !crossTenant {
			t.Fatal("count ran tenant-scoped")
		}
	})
}

// CE used to be capped at 100 users. Through the same wiring run.go uses, it
// must now allow any count.
func TestLicenseQuotaCheckCEIsUnlimited(t *testing.T) {
	prev := license.Current()
	t.Cleanup(func() { license.SetCurrent(prev) })
	license.SetCurrent(license.CE())

	check := licenseQuotaCheck(func() int { return license.Current().UserCap() },
		func(context.Context) (int64, error) { return 100_000, nil })
	if err := check(context.Background(), 1); err != nil {
		t.Fatalf("CE refused a create: err = %v", err)
	}
}
