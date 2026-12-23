package user

import (
	"context"
	"fmt"
)

// AmbiguousEmailError reports that several live users hold one address in
// different cases. It carries ids and not the address: errors reach logs.
type AmbiguousEmailError struct{ UserIDs []int64 }

func (e *AmbiguousEmailError) Error() string {
	return fmt.Sprintf("email held by several users: %v", e.UserIDs)
}

// EmailTaken reports whether a live user other than exceptID holds the address
// in any case. exceptID lets people change the case of their own address; pass
// 0 for an account that does not exist yet.
//
// Every write of an email goes through this check.
func EmailTaken(ctx context.Context, repo Repository, tenantID int64, email string, exceptID int64) (bool, error) {
	// Two rows settle it: at most one of them is exceptID.
	holders, err := repo.FindByEmailFold(ctx, tenantID, email, 2)
	if err != nil {
		return false, fmt.Errorf("check email: %w", err)
	}
	for _, u := range holders {
		if u.ID != exceptID {
			return true, nil
		}
	}
	return false, nil
}
