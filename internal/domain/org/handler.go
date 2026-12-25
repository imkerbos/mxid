package org

import (
	"github.com/gin-gonic/gin"
	"github.com/imkerbos/mxid/pkg/authz"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/ginutil"
	"github.com/imkerbos/mxid/pkg/pagination"
	"github.com/imkerbos/mxid/pkg/response"
	"github.com/imkerbos/mxid/pkg/tenantctx"
)

// Handler handles HTTP requests for organizations.
type Handler struct {
	service  *Service
	tenantID int64
	carried  authz.CarriedGrants
}

// NewHandler creates a new organization handler.
func NewHandler(service *Service, tenantID int64) *Handler {
	return &Handler{
		service:  service,
		tenantID: tenantID,
	}
}

// SetCarriedGrants injects the lookup of the roles bound to orgs. Until it is
// set, adding members and moving orgs are refused.
func (h *Handler) SetCarriedGrants(f authz.CarriedGrants) { h.carried = f }

// mayJoin reports whether the caller may put users under the org. Members
// inherit from every org above theirs, so the whole path counts.
func (h *Handler) mayJoin(c *gin.Context, orgID int64) bool {
	tenantID := tenantctx.FromContext(c, h.tenantID)
	ids, err := h.service.AncestorIDs(c.Request.Context(), tenantID, orgID)
	if err != nil {
		response.Forbidden(c, errcode.NumForbiddenScope, "organization path lookup failed")
		return false
	}
	return authz.MayJoin(c, h.carried, tenantID, "organization", ids...)
}

// GetTree returns the full organization tree.
func (h *Handler) GetTree(c *gin.Context) {
	tree, err := h.service.GetTree(c.Request.Context(), tenantctx.FromContext(c, h.tenantID))
	if err != nil {
		response.InternalError(c, "failed to get organization tree", err)
		return
	}
	response.OK(c, tree)
}

// Create creates a new organization.
func (h *Handler) Create(c *gin.Context) {
	var req CreateOrgRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}

	org, err := h.service.Create(c.Request.Context(), tenantctx.FromContext(c, h.tenantID), &req)
	if err != nil {
		response.MapError(c, err)
		return
	}

	response.Created(c, ToOrgResponse(org))
}

// Get retrieves a single organization by ID.
func (h *Handler) Get(c *gin.Context) {
	id, ok := ginutil.ParseInt64Param(c, "id")
	if !ok {
		return
	}

	org, err := h.service.GetByID(c.Request.Context(), id)
	if err != nil {
		response.MapError(c, err)
		return
	}

	response.OK(c, ToOrgResponse(org))
}

// Update updates an organization.
func (h *Handler) Update(c *gin.Context) {
	id, ok := ginutil.ParseInt64Param(c, "id")
	if !ok {
		return
	}

	var req UpdateOrgRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}

	org, err := h.service.Update(c.Request.Context(), id, &req)
	if err != nil {
		response.MapError(c, err)
		return
	}

	response.OK(c, ToOrgResponse(org))
}

// Delete soft-deletes an organization.
func (h *Handler) Delete(c *gin.Context) {
	id, ok := ginutil.ParseInt64Param(c, "id")
	if !ok {
		return
	}

	if err := h.service.Delete(c.Request.Context(), id); err != nil {
		response.MapError(c, err)
		return
	}

	response.OK(c, nil)
}

// Move moves an organization to a new parent.
func (h *Handler) Move(c *gin.Context) {
	id, ok := ginutil.ParseInt64Param(c, "id")
	if !ok {
		return
	}

	var req MoveOrgRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}

	// The moved org's members start inheriting from the new parent. At the top
	// level there is nothing to inherit.
	if req.ParentID != nil && !h.mayJoin(c, *req.ParentID) {
		return
	}

	if err := h.service.Move(c.Request.Context(), id, &req); err != nil {
		response.MapError(c, err)
		return
	}

	response.OK(c, nil)
}

// GetMembers returns paginated members of an organization.
func (h *Handler) GetMembers(c *gin.Context) {
	id, ok := ginutil.ParseInt64Param(c, "id")
	if !ok {
		return
	}

	p := pagination.Parse(c)
	userIDs, total, err := h.service.GetMembers(c.Request.Context(), id, p.Page, p.PageSize)
	if err != nil {
		response.MapError(c, err)
		return
	}

	response.Paginated(c, userIDs, total, p.Page, p.PageSize)
}

// AddMember adds a user to an organization.
func (h *Handler) AddMember(c *gin.Context) {
	id, ok := ginutil.ParseInt64Param(c, "id")
	if !ok {
		return
	}
	if !h.mayJoin(c, id) {
		return
	}

	var req AddMemberRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}

	if err := h.service.AddMember(c.Request.Context(), id, &req); err != nil {
		response.MapError(c, err)
		return
	}

	response.Created(c, nil)
}

// RemoveMember removes a user from an organization.
func (h *Handler) RemoveMember(c *gin.Context) {
	orgID, ok := ginutil.ParseInt64Param(c, "id")
	if !ok {
		return
	}

	userID, ok := ginutil.ParseInt64Param(c, "uid")
	if !ok {
		return
	}

	if err := h.service.RemoveMember(c.Request.Context(), userID, orgID); err != nil {
		response.MapError(c, err)
		return
	}

	response.OK(c, nil)
}

// ListUserOrgs returns every org the given user belongs to.
//
// Routed as GET /users/:id/orgs in the user-scoped section of the API (mirrors
// /users/:id/groups) so the user detail page can surface org membership — which
// previously had no display surface at all.
func (h *Handler) ListUserOrgs(c *gin.Context) {
	userID, ok := ginutil.ParseInt64Param(c, "id")
	if !ok {
		return
	}

	orgs, err := h.service.GetUserOrgs(c.Request.Context(), tenantctx.FromContext(c, h.tenantID), userID)
	if err != nil {
		response.InternalError(c, "failed to list organizations for user", err)
		return
	}

	response.OK(c, orgs)
}
