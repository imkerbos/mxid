package portal

import (
	"context"
	"errors"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/pkg/session"
)

// SecondStepFunc starts the second step of a passwordless login whose link or
// code has just been verified. nil, nil means the account may sign in and holds
// no factor, the only answer that lets the login open a session. Satisfied by
// authn.Engine.ChallengeSecondFactor, so the challenge is the one a password
// login gets and /auth/mfa/* completes both.
type SecondStepFunc func(ctx context.Context, namespace string, req *authn.AuthRequest, result *authn.AuthResult) (*authn.LoginResponse, error)

// challenge asks for user's second factor. Unwired is an error: without it a
// mailbox or a phone number alone would open an account that has a factor.
func (f SecondStepFunc) challenge(c *gin.Context, tenantID int64, authType string, user *UserInfo) (*authn.LoginResponse, error) {
	if f == nil {
		return nil, errors.New("second factor check not wired")
	}
	return f(c.Request.Context(), session.NamespacePortal,
		&authn.AuthRequest{TenantID: tenantID, AuthType: authType, ClientIP: c.ClientIP(), UserAgent: c.Request.UserAgent()},
		&authn.AuthResult{UserID: user.ID, Username: user.Username, DisplayName: user.DisplayName})
}
