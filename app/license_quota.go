package app

import (
	"context"
	"fmt"

	"github.com/imkerbos/mxid/internal/domain/user"
	"github.com/imkerbos/mxid/pkg/tenantscope"
)

// licenseQuotaCheck builds the user-count gate run before a user is created or
// restored. userCap is read on every call because the license can be replaced
// or lapse at runtime; it is 0 (unlimited) for CE and a lapsed license, and an
// active EE license's MaxUsers otherwise. Users already over the cap are
// grandfathered — only adding one more is blocked.
//
// A failed count REFUSES the operation. It used to allow it, which turned any
// database error at that moment into "no limit".
func licenseQuotaCheck(userCap func() int, countAll func(context.Context) (int64, error)) user.LicenseQuotaCheck {
	return func(ctx context.Context, _ int64) error {
		limit := userCap()
		if limit <= 0 {
			return nil // unlimited
		}
		// The count is platform-wide, not the creating tenant's; the escape
		// stops the isolation plugin from narrowing it.
		n, err := countAll(tenantscope.WithCrossTenant(ctx))
		if err != nil {
			return fmt.Errorf("license quota: count users: %w", err)
		}
		if n >= int64(limit) {
			return user.ErrLicenseQuotaExceeded
		}
		return nil
	}
}
