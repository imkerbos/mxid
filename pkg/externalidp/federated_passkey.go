package externalidp

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/pkg/ee/registry"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/response"
	"github.com/imkerbos/mxid/pkg/tenantscope"
)

// passkeyBodyLimit caps the passkey request bodies on these public routes; an
// assertion response is a few KiB at most.
const passkeyBodyLimit = 64 << 10

type passkeyBeginRequest struct {
	Token string `json:"token" binding:"required"`
}

type passkeyFinishRequest struct {
	Token      string          `json:"token" binding:"required"`
	Ceremony   string          `json:"ceremony" binding:"required"`
	Credential json.RawMessage `json:"credential" binding:"required"`
}

func bindPasskeyBody(c *gin.Context, v any) bool {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, passkeyBodyLimit)
	if err := c.ShouldBindJSON(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			response.Error(c, http.StatusRequestEntityTooLarge, errcode.NumBodyTooLarge, "request body too large", "")
			return false
		}
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return false
	}
	return true
}

// passkeySupported reports whether the passkey capability is injected in full.
func (h *PortalHandler) passkeySupported() bool {
	fp := h.federatedPasskey
	return fp != nil && fp.MFAMethods != nil && fp.LinkOffered != nil && fp.Begin != nil && fp.Finish != nil
}

// passkeyWired is passkeySupported for the ceremony routes: it answers
// "unavailable" when the capability is missing (nil = not offered, never a
// crash).
func (h *PortalHandler) passkeyWired(c *gin.Context) bool {
	if !h.passkeySupported() {
		response.Forbidden(c, errcode.NumPasskeyUnavailable, "passkeys are not available here")
		return false
	}
	return true
}

// mfaOptions tells the login page what the parked federated MFA step can be
// answered with. Only a holder of a live ext_mfa token gets an answer, and
// they have already passed this account's federated first factor, so it is
// what the local login tells a user who passed the password. An empty list
// means only a backup code works here.
func (h *PortalHandler) mfaOptions(c *gin.Context) {
	p, err := h.peekMFA(c, c.Query("token"))
	if err != nil {
		response.BadRequest(c, errcode.NumInputRejected, "mfa session expired, restart login")
		return
	}
	// Without the passkey capability the step is the TOTP one it always was.
	methods := []string{"totp"}
	if h.passkeySupported() {
		ctx := tenantscope.WithTenant(c.Request.Context(), p.TenantID)
		if methods, err = h.federatedPasskey.MFAMethods(ctx, p.UserID); err != nil {
			response.InternalError(c, "mfa status check failed", err)
			return
		}
	}
	response.OK(c, gin.H{"mfa_methods": methods})
}

// mfaPasskeyBegin starts a passkey answer to the parked federated MFA step.
// The token is peeked, not consumed: cancelling the prompt leaves the TOTP
// path open. The user is the parked one, never the request's.
func (h *PortalHandler) mfaPasskeyBegin(c *gin.Context) {
	var req passkeyBeginRequest
	if !bindPasskeyBody(c, &req) || !h.passkeyWired(c) {
		return
	}
	p, err := h.peekMFA(c, req.Token)
	if err != nil {
		response.BadRequest(c, errcode.NumInputRejected, "mfa session expired, restart login")
		return
	}
	ctx := tenantscope.WithTenant(c.Request.Context(), p.TenantID)
	ceremony, options, err := h.federatedPasskey.Begin(ctx, registry.FederatedPasskeyMFA, req.Token, p.UserID, c.ClientIP())
	if err != nil {
		h.respondMFAError(c, err)
		return
	}
	response.OK(c, gin.H{"ceremony": ceremony, "options": options})
}

// mfaPasskeyFinish completes the parked federated login with a passkey. A
// refused assertion is treated exactly as a wrong TOTP code on verifyMFA: the
// token is kept for a retry inside its TTL, the failure counts on the same
// limiter, and the answer is the same error. Success goes through the same
// completion verifyMFA uses.
func (h *PortalHandler) mfaPasskeyFinish(c *gin.Context) {
	var req passkeyFinishRequest
	if !bindPasskeyBody(c, &req) || !h.passkeyWired(c) {
		return
	}
	p, err := h.peekMFA(c, req.Token)
	if err != nil {
		response.BadRequest(c, errcode.NumInputRejected, "mfa session expired, restart login")
		return
	}
	ctx := tenantscope.WithTenant(c.Request.Context(), p.TenantID)
	c.Request = c.Request.WithContext(ctx)
	if err := h.federatedPasskey.Finish(ctx, registry.FederatedPasskeyMFA, req.Token, p.UserID, c.ClientIP(), req.Ceremony, req.Credential); err != nil {
		h.respondMFAError(c, err)
		return
	}
	h.completeMFA(c, req.Token, p)
}

// linkPasskeyBegin starts a passkey proof for the identity-link step. The
// account is the parked candidate, chosen by server-side matching. The
// ceremony is discoverable, so its options do not depend on that account:
// begin answers the same whether or not it holds a passkey.
func (h *PortalHandler) linkPasskeyBegin(c *gin.Context) {
	var req passkeyBeginRequest
	if !bindPasskeyBody(c, &req) || !h.passkeyWired(c) {
		return
	}
	if h.bindIdentity == nil {
		response.InternalError(c, "external identity link not configured")
		return
	}
	p, err := h.peekLink(c, req.Token)
	if err != nil {
		response.BadRequest(c, errcode.NumInputRejected, "link session expired, restart login")
		return
	}
	ctx := tenantscope.WithTenant(c.Request.Context(), p.TenantID)
	ceremony, options, err := h.federatedPasskey.Begin(ctx, registry.FederatedPasskeyLink, req.Token, p.CandidateUserID, c.ClientIP())
	if err != nil {
		h.respondMFAError(c, err)
		return
	}
	response.OK(c, gin.H{"ceremony": ceremony, "options": options})
}

// linkPasskeyFinish links the identity once a passkey of the parked candidate
// account verified. A refusal (including a passkey of any other account) is
// handled as a wrong code on linkVerify: token kept, failure counted.
func (h *PortalHandler) linkPasskeyFinish(c *gin.Context) {
	var req passkeyFinishRequest
	if !bindPasskeyBody(c, &req) || !h.passkeyWired(c) {
		return
	}
	if h.bindIdentity == nil {
		response.InternalError(c, "external identity link not configured")
		return
	}
	p, err := h.peekLink(c, req.Token)
	if err != nil {
		response.BadRequest(c, errcode.NumInputRejected, "link session expired, restart login")
		return
	}
	ctx := tenantscope.WithTenant(c.Request.Context(), p.TenantID)
	c.Request = c.Request.WithContext(ctx)
	if err := h.federatedPasskey.Finish(ctx, registry.FederatedPasskeyLink, req.Token, p.CandidateUserID, c.ClientIP(), req.Ceremony, req.Credential); err != nil {
		h.respondMFAError(c, err)
		return
	}
	h.completeLink(c, req.Token, p)
}
