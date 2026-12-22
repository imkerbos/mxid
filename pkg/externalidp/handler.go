package externalidp

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/imkerbos/mxid/pkg/authz"
	"github.com/imkerbos/mxid/pkg/ee/feature"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/response"
	"github.com/imkerbos/mxid/pkg/tenantctx"
)

// AdminHandler exposes CRUD over external IdPs to the console.
//
// All routes here are mounted under /api/v1/console/external-idps. Permission
// gating is applied at register time (role.permission.manage / role.read) so
// only platform admins can edit IdP configuration.
type AdminHandler struct {
	svc      *Service
	tenantID int64
	// Same inputs the login handlers resolve the callback base from, so the
	// callback-urls route shows exactly what they send (see callbackBase).
	baseURL     string
	urlProvider externalURLsFunc
}

// NewAdminHandler returns a handler for the console-side IdP routes.
func NewAdminHandler(svc *Service, tenantID int64) *AdminHandler {
	return &AdminHandler{svc: svc, tenantID: tenantID}
}

// WithCallbackBase gives the handler the boot-time base URL and the settings
// URL provider the login handlers are built with, for the callback-urls route.
// Without it that route refuses rather than show an address nothing sends.
func (h *AdminHandler) WithCallbackBase(baseURL string, urlProvider externalURLsFunc) *AdminHandler {
	h.baseURL = baseURL
	h.urlProvider = urlProvider
	return h
}

// RegisterRoutes mounts the admin endpoints. Caller decides authz middleware.
func (h *AdminHandler) RegisterRoutes(rg *gin.RouterGroup) {
	g := rg.Group("/external-idps")
	{
		g.GET("", authz.Require("idp.read", nil), h.List)
		g.GET("/types", authz.Require("idp.read", nil), h.ListTypes)
		g.GET("/type-info", authz.Require("idp.read", nil), h.ListTypeInfo)
		g.GET("/callback-urls", authz.Require("idp.read", nil), h.CallbackURLs)
		// The license is checked per provider type inside the service, not
		// here: generic OIDC is free, the vendor connectors are licensed.
		g.POST("", authz.Require("idp.create", nil), h.Create)
		g.GET("/:id", authz.Require("idp.read", nil), h.Get)
		g.PUT("/:id", authz.Require("idp.update", nil), h.Update)
		g.DELETE("/:id", authz.Require("idp.delete", nil), h.Delete)
	}

	// Declare these to the deny-by-default authz gateway at mount time. authz.Require
	// only self-registers a route at REQUEST time, which is too late: the gateway
	// denies (403) before the Require middleware runs, so a console route with
	// only authz.Require is hard-denied from boot. Protect does what an entry in
	// app's consoleProtectedRoutes does. Paths are the absolute console paths
	// (initFeature mounts this group on the /api/v1/console group).
	const base = "/api/v1/console/external-idps"
	authz.Protect(http.MethodGet, base, "idp.read")
	authz.Protect(http.MethodGet, base+"/types", "idp.read")
	authz.Protect(http.MethodGet, base+"/type-info", "idp.read")
	authz.Protect(http.MethodGet, base+"/callback-urls", "idp.read")
	authz.Protect(http.MethodPost, base, "idp.create")
	authz.Protect(http.MethodGet, base+"/:id", "idp.read")
	authz.Protect(http.MethodPut, base+"/:id", "idp.update")
	authz.Protect(http.MethodDelete, base+"/:id", "idp.delete")
}

func (h *AdminHandler) List(c *gin.Context) {
	items, err := h.svc.List(c.Request.Context(), tenantctx.FromContext(c, h.tenantID), false)
	if err != nil {
		response.InternalError(c, "list idps failed", err)
		return
	}
	response.OK(c, MaskList(items))
}

// ListTypes surfaces the provider type identifiers the build supports, so
// the create form can render a dropdown.
func (h *AdminHandler) ListTypes(c *gin.Context) {
	response.OK(c, DefaultRegistry.Types())
}

// ListTypeInfo is ListTypes with each type's license requirement, so the UI
// can mark the types this license cannot create. /types keeps its string[]
// shape for the shipped frontend.
func (h *AdminHandler) ListTypeInfo(c *gin.Context) {
	response.OK(c, h.svc.registry.TypeInfos())
}

// CallbackCodePlaceholder stands for the IdP code in the callback-urls
// templates. buildRedirectURI inserts the code verbatim, so replacing the
// placeholder with a code yields exactly the redirect_uri the login sends.
const CallbackCodePlaceholder = "{code}"

// CallbackURLTemplates is the callback-urls response: one template per login flow.
type CallbackURLTemplates struct {
	Console     string `json:"console"`
	Portal      string `json:"portal"`
	Placeholder string `json:"placeholder"`
}

// CallbackURLs returns the redirect URIs an admin must register upstream,
// built by the same callbackBase + buildRedirectURI the login flows use. The
// tenant is the handler's own, as in the login handlers, so the two cannot
// resolve different settings.
func (h *AdminHandler) CallbackURLs(c *gin.Context) {
	base := callbackBase(c.Request.Context(), h.urlProvider, h.tenantID, h.baseURL)
	// Fail closed: a template on an empty base would be a relative path the
	// admin cannot register anywhere.
	if strings.TrimRight(base, "/") == "" {
		response.Error(c, http.StatusInternalServerError, errcode.NumNotConfigured,
			"external callback base URL is not configured", "")
		return
	}
	response.OK(c, CallbackURLTemplates{
		Console:     buildRedirectURI(base, consoleCallbackNamespace, CallbackCodePlaceholder),
		Portal:      buildRedirectURI(base, portalCallbackNamespace, CallbackCodePlaceholder),
		Placeholder: CallbackCodePlaceholder,
	})
}

func (h *AdminHandler) Create(c *gin.Context) {
	var req CreateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, err.Error())
		return
	}
	idp, err := h.svc.Create(c.Request.Context(), tenantctx.FromContext(c, h.tenantID), &req)
	if err != nil {
		if errors.Is(err, ErrLicenseRequired) {
			feature.Deny(c)
			return
		}
		if errors.Is(err, ErrIDPCodeExists) {
			response.Error(c, http.StatusConflict, errcode.NumConflict, err.Error(), "")
			return
		}
		response.BadRequest(c, errcode.NumInvalidInput, err.Error())
		return
	}
	response.Created(c, Mask(idp))
}

func (h *AdminHandler) Get(c *gin.Context) {
	id, err := parseID(c, "id")
	if err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid id")
		return
	}
	idp, err := h.svc.Get(c.Request.Context(), id)
	if err != nil {
		if errors.Is(err, ErrIDPNotFound) {
			response.NotFound(c, errcode.NumNotFound, err.Error())
			return
		}
		response.InternalError(c, "get idp failed", err)
		return
	}
	response.OK(c, Mask(idp))
}

func (h *AdminHandler) Update(c *gin.Context) {
	id, err := parseID(c, "id")
	if err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid id")
		return
	}
	var req UpdateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, err.Error())
		return
	}
	idp, err := h.svc.Update(c.Request.Context(), id, &req)
	if err != nil {
		if errors.Is(err, ErrIDPNotFound) {
			response.NotFound(c, errcode.NumNotFound, err.Error())
			return
		}
		if errors.Is(err, ErrLicenseRequired) {
			feature.Deny(c)
			return
		}
		response.BadRequest(c, errcode.NumInvalidInput, err.Error())
		return
	}
	response.OK(c, Mask(idp))
}

func (h *AdminHandler) Delete(c *gin.Context) {
	id, err := parseID(c, "id")
	if err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid id")
		return
	}
	if err := h.svc.Delete(c.Request.Context(), id); err != nil {
		response.InternalError(c, "delete idp failed", err)
		return
	}
	response.OK(c, nil)
}

func parseID(c *gin.Context, name string) (int64, error) {
	return strconv.ParseInt(c.Param(name), 10, 64)
}
