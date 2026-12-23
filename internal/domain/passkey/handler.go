package passkey

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/pkg/authz"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/event"
	"github.com/imkerbos/mxid/pkg/ginutil"
	"github.com/imkerbos/mxid/pkg/response"
)

// FinishBodyLimit caps a finish request. A real attestation response with
// "none" attestation is well under 2 KiB; a packed one with a certificate
// chain stays under 16 KiB. The global 1 MiB default is far looser than any
// authenticator needs.
const FinishBodyLimit = 64 << 10

// Audit event types for the passkey lifecycle. Register and delete reuse the
// existing mfa.* pair (type "webauthn"), so the audit page's MFA filter and
// the auth chain class already cover them; rename has its own.
const (
	TypeWebAuthn = "webauthn"
)

// SelfDeps are what the self-service handler needs beyond the service.
type SelfDeps struct {
	// Namespace is the session namespace the routes are mounted in.
	Namespace string
	// HasMFA reports whether the user already holds any second factor; adding
	// another factor then requires a fresh step-up, so a stolen session cookie
	// cannot plant a passkey of its own.
	HasMFA func(ctx context.Context, userID int64) (bool, error)
	// StepUpFresh reports whether this request's session passed step-up within
	// the sudo window, with a proof that counts for the factors held now.
	StepUpFresh func(c *gin.Context) bool
	// LoginProof lets forced first-factor enrolment rely on the login itself
	// (authn.EnrolGate.LoginProof). nil is never.
	LoginProof func(c *gin.Context) bool
	// HasLocalPassword decides whether a factor-less account must step up with
	// its password before enrolling its first factor (authn.EnrolGate). nil
	// is read as "has a password".
	HasLocalPassword func(ctx context.Context, tenantID, userID int64) (bool, error)
	// ClearOtherStepUps drops the step-up stamp of the user's other sessions
	// once a first factor is registered: nothing they proved before it may
	// outlive it. The registering session's own window is left alone, because
	// enrolling a factor proves nothing about who holds the account.
	ClearOtherStepUps func(ctx context.Context, userID int64, keepSessionID string)
	Bus               *event.Bus
}

// SelfHandler serves /security/mfa/passkeys for the signed-in user. The user
// is always the session's; no route takes a user id.
type SelfHandler struct {
	svc *Service
	d   SelfDeps
}

// NewSelfHandler builds the self-service handler.
func NewSelfHandler(svc *Service, d SelfDeps) *SelfHandler { return &SelfHandler{svc: svc, d: d} }

// Register mounts the routes. Under /security/mfa so the mandatory-enrolment
// gate lets a pending session reach them, exactly as it does TOTP setup.
func (h *SelfHandler) Register(rg *gin.RouterGroup) {
	g := rg.Group("/security/mfa/passkeys")
	g.GET("", h.list)
	g.POST("/register/begin", h.beginRegister)
	g.POST("/register/finish", h.finishRegister)
	g.PATCH("/:id", h.rename)
	g.DELETE("/:id", h.remove)
}

// ListResponse is the GET body.
type ListResponse struct {
	// Available is false when no relying party resolves for this surface (for
	// example a console served outside the RP ID); registration and use are
	// then refused here.
	Available bool   `json:"available"`
	Limit     int    `json:"limit"`
	Items     []View `json:"items"`
}

func (h *SelfHandler) list(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}
	items, err := h.svc.List(c.Request.Context(), userID)
	if err != nil {
		response.InternalError(c, "failed to list passkeys", err)
		return
	}
	response.OK(c, ListResponse{
		Available: h.svc.Available(c.Request.Context(), h.d.Namespace),
		Limit:     MaxPerUser,
		Items:     items,
	})
}

// allowEnrol applies the shared enrolment gate (authn.EnrolGate) and reports
// whether the user already held a factor. Fails closed on a lookup error.
func (h *SelfHandler) allowEnrol(c *gin.Context, userID int64) (hadFactor, ok bool) {
	if h.d.HasMFA == nil || h.d.StepUpFresh == nil {
		response.InternalError(c, "passkey step-up not configured")
		return false, false
	}
	has, err := h.d.HasMFA(c.Request.Context(), userID)
	if err != nil {
		response.InternalError(c, "mfa status check failed", err)
		return false, false
	}
	gate := authn.EnrolGate{StepUpFresh: h.d.StepUpFresh, LoginProof: h.d.LoginProof, HasLocalPassword: h.d.HasLocalPassword}
	return has, gate.Allow(c, userID, has)
}

func (h *SelfHandler) beginRegister(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}
	sid, _ := authn.GetSessionID(c)
	if sid == "" {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}
	if _, ok := h.allowEnrol(c, userID); !ok {
		return
	}
	begin, err := h.svc.BeginRegistration(c.Request.Context(), h.d.Namespace, userID, registerBinding(sid))
	if err != nil {
		writeError(c, err)
		return
	}
	response.OK(c, begin)
}

// FinishRegisterRequest is the finish body. Credential is the
// PublicKeyCredential the browser returned, JSON-encoded with base64url binary
// fields (the shape go-webauthn parses).
type FinishRegisterRequest struct {
	Ceremony   string          `json:"ceremony" binding:"required"`
	Name       string          `json:"name"`
	Credential json.RawMessage `json:"credential" binding:"required"`
}

func (h *SelfHandler) finishRegister(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}
	sid, _ := authn.GetSessionID(c)
	if sid == "" {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}
	var req FinishRegisterRequest
	if !bindLimited(c, &req) {
		return
	}
	// Re-checked at finish: the window may have lapsed since begin.
	hadFactor, ok := h.allowEnrol(c, userID)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	v, err := h.svc.FinishRegistration(ctx, h.d.Namespace, userID, registerBinding(sid), req.Ceremony, req.Name, req.Credential)
	if err != nil {
		writeError(c, err)
		return
	}
	if !hadFactor && h.d.ClearOtherStepUps != nil {
		h.d.ClearOtherStepUps(ctx, userID, sid)
	}
	publish(c, h.d.Bus, event.MFAEnabled, map[string]any{
		"user_id": userID, "tenant_id": tenantOf(c), "type": TypeWebAuthn,
		"passkey_id": v.ID, "name": v.Name,
	})
	response.OK(c, v)
}

// RenameRequest is the PATCH body.
type RenameRequest struct {
	Name string `json:"name" binding:"required"`
}

func (h *SelfHandler) rename(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}
	id, ok := ginutil.ParseInt64Param(c, "id")
	if !ok {
		return
	}
	var req RenameRequest
	if !bindLimited(c, &req) {
		return
	}
	v, err := h.svc.Rename(c.Request.Context(), userID, id, req.Name)
	if err != nil {
		writeError(c, err)
		return
	}
	publish(c, h.d.Bus, event.MFAUpdated, map[string]any{
		"user_id": userID, "tenant_id": tenantOf(c), "type": TypeWebAuthn,
		"passkey_id": v.ID, "name": v.Name,
	})
	response.OK(c, v)
}

func (h *SelfHandler) remove(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}
	id, ok := ginutil.ParseInt64Param(c, "id")
	if !ok {
		return
	}
	// Deleting a factor always needs a fresh step-up: the person removing it
	// must be able to prove they are the one who holds it.
	if !authn.RequireFreshStepUpToRemoveFactor(c, h.d.StepUpFresh) {
		return
	}
	v, err := h.svc.Delete(c.Request.Context(), userID, id)
	if err != nil {
		writeError(c, err)
		return
	}
	publish(c, h.d.Bus, event.MFADisabled, map[string]any{
		"user_id": userID, "tenant_id": tenantOf(c), "type": TypeWebAuthn,
		"passkey_id": v.ID, "name": v.Name,
	})
	response.OK(c, gin.H{"deleted": true})
}

// AdminHandler serves the console's per-user passkey list and delete.
type AdminHandler struct {
	svc   *Service
	bus   *event.Bus
	fresh func(*gin.Context) bool
}

// NewAdminHandler builds the admin handler. fresh is the console's self-service
// step-up check, asked when the target is the caller; nil refuses that case.
func NewAdminHandler(svc *Service, bus *event.Bus, fresh func(*gin.Context) bool) *AdminHandler {
	return &AdminHandler{svc: svc, bus: bus, fresh: fresh}
}

// Register mounts the admin routes. Same permission pair as the existing
// per-user MFA routes (user.read to see, user.mfa.manage to remove); the
// console DELETE is additionally step-up-gated by authn.StepUpMiddleware.
func (h *AdminHandler) Register(rg *gin.RouterGroup) {
	rg.GET("/users/:id/passkeys", authz.Require("user.read", nil), h.list)
	rg.DELETE("/users/:id/passkeys/:pid", authz.Require("user.mfa.manage", nil), h.remove)
}

func (h *AdminHandler) list(c *gin.Context) {
	id, ok := ginutil.ParseInt64Param(c, "id")
	if !ok {
		return
	}
	items, err := h.svc.List(c.Request.Context(), id)
	if err != nil {
		response.InternalError(c, "failed to list passkeys", err)
		return
	}
	response.OK(c, items)
}

func (h *AdminHandler) remove(c *gin.Context) {
	id, ok := ginutil.ParseInt64Param(c, "id")
	if !ok {
		return
	}
	pid, ok := ginutil.ParseInt64Param(c, "pid")
	if !ok {
		return
	}
	if !authz.MayAdministerTarget(c, id) {
		return
	}
	if !authn.RequireFreshStepUpOnSelf(c, id, h.fresh) {
		return
	}
	v, err := h.svc.Delete(c.Request.Context(), id, pid)
	if err != nil {
		writeError(c, err)
		return
	}
	actor, _ := ginutil.UserIDFromContext(c)
	publish(c, h.bus, event.MFADisabled, map[string]any{
		"user_id": id, "tenant_id": tenantOf(c), "type": TypeWebAuthn,
		"passkey_id": v.ID, "name": v.Name, "actor_id": actor,
	})
	response.OK(c, gin.H{"deleted": true})
}

// bindLimited binds a JSON body under FinishBodyLimit.
func bindLimited(c *gin.Context, v any) bool {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, FinishBodyLimit)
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

func writeError(c *gin.Context, err error) {
	if _, ok := errcode.Lookup(err); ok {
		response.MapError(c, err)
		return
	}
	response.InternalError(c, "passkey operation failed", err)
}

func publish(c *gin.Context, bus *event.Bus, typ string, payload map[string]any) {
	if bus == nil {
		return
	}
	bus.Publish(c.Request.Context(), event.Event{Type: typ, Payload: payload})
}

func tenantOf(c *gin.Context) int64 {
	tid, _ := authn.GetTenantID(c)
	return tid
}

// registerBinding ties a registration ceremony to the session that began it.
func registerBinding(sessionID string) string { return "register:" + sessionID }
