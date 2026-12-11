package resourceserver

import (
	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/pkg/authz"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/ginutil"
	"github.com/imkerbos/mxid/pkg/response"
	"github.com/imkerbos/mxid/pkg/tenantctx"
)

// Handler serves the console API. Permissions reuse the app catalog: a
// resource server only matters through the apps allowed to request it, and
// whoever may edit an app's OIDC settings already decides what it can reach.
// DELETE is a high-risk console method, so the step-up middleware demands a
// fresh MFA for it. Disabling does not: it only ever removes access, and it is
// the emergency switch that has to work fast.
type Handler struct {
	svc        *Service
	defaultTID int64
}

func NewHandler(svc *Service, defaultTID int64) *Handler {
	return &Handler{svc: svc, defaultTID: defaultTID}
}

func (h *Handler) RegisterRoutes(rg *gin.RouterGroup) {
	g := rg.Group("/oidc/resource-servers")
	g.GET("", authz.Require("app.read", nil), h.list)
	g.POST("", authz.Require("app.update", nil), h.create)
	g.GET("/:id", authz.Require("app.read", nil), h.get)
	g.PUT("/:id", authz.Require("app.update", nil), h.update)
	g.DELETE("/:id", authz.Require("app.delete", nil), h.delete)
}

func (h *Handler) tenantID(c *gin.Context) int64 { return tenantctx.FromContext(c, h.defaultTID) }

func (h *Handler) list(c *gin.Context) {
	out, err := h.svc.List(c.Request.Context(), h.tenantID(c))
	if err != nil {
		response.MapError(c, err)
		return
	}
	response.OK(c, out)
}

func (h *Handler) get(c *gin.Context) {
	id, ok := ginutil.ParseInt64Param(c, "id")
	if !ok {
		return
	}
	out, err := h.svc.Get(c.Request.Context(), h.tenantID(c), id)
	if err != nil {
		response.MapError(c, err)
		return
	}
	response.OK(c, out)
}

type createBody struct {
	Identifier  string       `json:"identifier"`
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Scopes      []ScopeInput `json:"scopes"`
}

func (h *Handler) create(c *gin.Context) {
	var body createBody
	if err := c.ShouldBindJSON(&body); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}
	out, err := h.svc.Create(c.Request.Context(), h.tenantID(c), CreateInput(body))
	if err != nil {
		response.MapError(c, err)
		return
	}
	response.OK(c, out)
}

type updateBody struct {
	Name        *string       `json:"name"`
	Description *string       `json:"description"`
	Enabled     *bool         `json:"enabled"`
	Scopes      *[]ScopeInput `json:"scopes"`
}

func (h *Handler) update(c *gin.Context) {
	id, ok := ginutil.ParseInt64Param(c, "id")
	if !ok {
		return
	}
	var body updateBody
	if err := c.ShouldBindJSON(&body); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}
	out, err := h.svc.Update(c.Request.Context(), h.tenantID(c), id, UpdateInput(body))
	if err != nil {
		response.MapError(c, err)
		return
	}
	response.OK(c, out)
}

func (h *Handler) delete(c *gin.Context) {
	id, ok := ginutil.ParseInt64Param(c, "id")
	if !ok {
		return
	}
	if err := h.svc.Delete(c.Request.Context(), h.tenantID(c), id); err != nil {
		response.MapError(c, err)
		return
	}
	response.OK(c, gin.H{"deleted": true})
}
