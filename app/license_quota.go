package app

import (
	"context"
	"fmt"

	"github.com/imkerbos/mxid/internal/domain/user"
	"github.com/imkerbos/mxid/pkg/ee/license"
	"github.com/imkerbos/mxid/pkg/tenantscope"
)

// licenseQuotaCheck builds the user-count gate run before a user is created or
// restored. The cap comes from the live license: CE and a lapsed EE license get
// CEMaxUsers, an active EE license its MaxUsers (0 = unlimited). Users already
// over the cap are grandfathered — only adding one more is blocked.
//
// A failed count REFUSES the operation. It used to allow it, which turned any
// database error at that moment into "no limit".
func licenseQuotaCheck(countAll func(context.Context) (int64, error)) user.LicenseQuotaCheck {
	return func(ctx context.Context, _ int64) error {
		limit := license.Current().UserCap()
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
