package portal

import (
	"context"
	"errors"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/response"
)

var errAccountCheckMissing = errors.New("account status check is not wired")

// AccountCheck is authn.Engine.RequireActiveAccount: it refuses, and records
// the refusal of, a sign-in to an account that may not sign in.
type AccountCheck func(ctx context.Context, userID int64, req *authn.AuthRequest, stage string) error

// check runs f for the sign-in c carries. A missing check refuses.
func (f AccountCheck) check(c *gin.Context, tenantID, userID int64, authType string) error {
	if f == nil {
		return errAccountCheckMissing
	}
	return f(c.Request.Context(), userID, &authn.AuthRequest{
		TenantID:  tenantID,
		AuthType:  authType,
		ClientIP:  c.ClientIP(),
		UserAgent: c.Request.UserAgent(),
	}, "login")
}

// respondAccountRefused answers as password sign-in does for the same refusal.
func respondAccountRefused(c *gin.Context, err error) {
	switch {
	case errors.Is(err, authn.ErrAccountLocked):
		response.Forbidden(c, errcode.NumAccountLocked, "account is locked")
	case errors.Is(err, authn.ErrAccountDisabled):
		response.Forbidden(c, errcode.NumAccountDisabled, "account is disabled")
	case errors.Is(err, authn.ErrAuthFailed):
		response.Unauthorized(c, errcode.NumUnauthenticated, "invalid credentials")
	default:
		response.InternalError(c, "failed to check account status", err)
	}
}
