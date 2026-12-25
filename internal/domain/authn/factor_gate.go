package authn

import (
	"context"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/response"
)

// Self-service second-factor writes share these gates, so TOTP and
// passkeys cannot drift apart again. Both answer a refusal with the step-up
// contract (403 NumStepUpRequiredNum), which the SPA interceptor turns into
// the step-up prompt and a single retry.

// RequireFreshStepUpToRemoveFactor gates removing a second factor (TOTP or a
// passkey): the session must have passed step-up inside the sudo window, so
// a stolen session cookie cannot strip the owner's factor and enrol its own.
// fresh nil fails closed.
func RequireFreshStepUpToRemoveFactor(c *gin.Context, fresh func(*gin.Context) bool) bool {
	return RequireFreshStepUp(c, fresh)
}

// RequireFreshStepUp is the bare gate the self-service writes share: refused
// with the step-up contract unless fresh says otherwise. fresh nil fails closed.
func RequireFreshStepUp(c *gin.Context, fresh func(*gin.Context) bool) bool {
	if fresh == nil || !fresh(c) {
		response.Forbidden(c, errcode.NumStepUpRequiredNum, "step-up mfa required for this operation")
		return false
	}
	return true
}

// RequireFreshStepUpOnSelf gates an admin route that can also reach the
// caller's own account: there it demands the step-up the self-service route
// demands, whatever the MFA mode, or a stolen console session holding the admin
// permission would strip its owner's factors without one. Other targets pass;
// the route's permission and target guard decide those. An unknown caller is
// refused.
func RequireFreshStepUpOnSelf(c *gin.Context, targetID int64, fresh func(*gin.Context) bool) bool {
	caller, ok := GetUserID(c)
	if !ok || caller == 0 {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return false
	}
	if caller != targetID {
		return true
	}
	return RequireFreshStepUp(c, fresh)
}

// EnrolGate decides whether a request may enrol a second factor.
type EnrolGate struct {
	// StepUpFresh reports whether this request's session passed step-up
	// within the sudo window, with a proof that counts for the factors the
	// account holds now (session.Session.StepUpFresh).
	StepUpFresh func(c *gin.Context) bool
	// LoginProof reports whether the login itself (password, external IdP, magic
	// link or SMS code) may stand in for the step-up: it is recent AND policy
	// obliges this user to hold a factor.
	// Consulted for a first factor only. nil is never.
	LoginProof func(c *gin.Context) bool
	// HasLocalPassword reports whether the account has a usable local
	// password (the step-up method a factor-less account is challenged for).
	// nil is read as "has a password", so an unwired gate demands step-up.
	HasLocalPassword func(ctx context.Context, tenantID, userID int64) (bool, error)
}

// Allow reports whether the request may enrol a factor, having written the
// refusal otherwise. hasFactor is whether the account already holds a factor
// that counts for this enrolment.
//
//   - A fresh session may always enrol.
//   - Mandatory enrolment of a first factor right after a login asks for nothing
//     more (LoginProof). Enrolling one voluntarily does.
//   - An account that holds a factor must step up with it first.
//   - An account with none must step up with its password, or a stolen cookie
//     could plant its own first factor (and backup codes with it). A session
//     under the mandatory-enrolment gate is NOT exempt: that flag is set from
//     policy on every new session, including one an old cookie obtains through
//     seamless SSO, so it says nothing about who is asking.
//   - An account with no factor AND no usable password (an external-identity
//     account) has nothing to step up with. It is let through, or it could
//     never get a factor at all; for such an account the session itself is
//     the only credential, so a stolen session can still enrol a first factor
//     there.
func (g EnrolGate) Allow(c *gin.Context, userID int64, hasFactor bool) bool {
	if g.StepUpFresh != nil && g.StepUpFresh(c) {
		return true
	}
	if !hasFactor {
		if g.LoginProof != nil && g.LoginProof(c) {
			return true
		}
		hasPassword := true
		if g.HasLocalPassword != nil {
			tid, _ := GetTenantID(c)
			has, err := g.HasLocalPassword(c.Request.Context(), tid, userID)
			if err != nil {
				response.InternalError(c, "password status check failed", err)
				return false
			}
			hasPassword = has
		}
		if !hasPassword {
			return true
		}
	}
	response.Forbidden(c, errcode.NumStepUpRequiredNum, "step-up mfa required for this operation")
	return false
}
