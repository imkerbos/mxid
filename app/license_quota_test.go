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
	prev := license.Current()
	t.Cleanup(func() { license.SetCurrent(prev) })
	license.SetCurrent(license.CE()) // cap = CEMaxUsers

	countIs := func(n int64) func(context.Context) (int64, error) {
		return func(context.Context) (int64, error) { return n, nil }
	}

	t.Run("under the cap is allowed", func(t *testing.T) {
		if err := licenseQuotaCheck(countIs(license.CEMaxUsers-1))(context.Background(), 1); err != nil {
			t.Fatalf("err = %v, want nil", err)
		}
	})
	t.Run("at the cap is refused", func(t *testing.T) {
		err := licenseQuotaCheck(countIs(license.CEMaxUsers))(context.Background(), 1)
		if !errors.Is(err, user.ErrLicenseQuotaExceeded) {
			t.Fatalf("err = %v, want ErrLicenseQuotaExceeded", err)
		}
	})
	t.Run("a failed count refuses instead of allowing", func(t *testing.T) {
		boom := errors.New("db down")
		err := licenseQuotaCheck(func(context.Context) (int64, error) { return 0, boom })(context.Background(), 1)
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
	// narrows it to one tenant and every tenant gets its own 100.
	t.Run("the count runs cross-tenant", func(t *testing.T) {
		var crossTenant bool
		check := licenseQuotaCheck(func(ctx context.Context) (int64, error) {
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
