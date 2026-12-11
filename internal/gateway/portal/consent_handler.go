package portal

import (
	"context"
	"net/url"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/internal/domain/consent"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/event"
	"github.com/imkerbos/mxid/pkg/response"
	"github.com/imkerbos/mxid/pkg/saferedirect"
	"github.com/imkerbos/mxid/pkg/ssoflow"
)

// ConsentApp carries the public-facing details a portal consent UI needs to
// render the prompt. Backend resolves this from app.Module so the handler
// stays decoupled from the app domain.
type ConsentApp struct {
	ID          int64  `json:"id,string"`
	Name        string `json:"name"`
	Description string `json:"description"`
	LogoURL     string `json:"logo_url"`
	HomeURL     string `json:"home_url"`
	// ClientHost is the host of a client registered by metadata document URL
	// (its client_id), shown so the user sees who actually operates the
	// client — the name is the administrator's label, not proof.
	ClientHost string `json:"client_host,omitempty"`
}

// ConsentQuerier abstracts the app + scope info lookup the portal consent
// page needs. Implemented by the cmd/server adapter against app.Module.
type ConsentQuerier interface {
	GetApp(ctx context.Context, appID int64) (*ConsentApp, error)
	// CanAccessApp reports whether the user passes the app's access policy.
	// The consent prompt renders app metadata for an app id taken from the
	// query string, so it must be gated like a launch.
	CanAccessApp(ctx context.Context, userID, appID, tenantID int64) (bool, error)
}

// ConsentScopeLabeler optionally describes scopes the OIDC engine does not
// know: those resource servers declare. Only scopes declared by a resource
// the app may request are described; the rest keep their raw name.
type ConsentScopeLabeler interface {
	ScopeLabels(ctx context.Context, appID int64, scopes []string) (map[string]string, error)
}

type consentHandler struct {
	consentSvc *consent.Service
	queryier   ConsentQuerier
	tenantID   int64
	bus        *event.Bus
	// confirm mints the one-time SSO login-confirmation token that the protocol
	// replay consumes; set so approve can issue it. nil = feature off.
	confirm *ssoflow.ConfirmStore
}

// scopeDescriptions provides a Chinese-language label per OIDC scope. Tracked
// per scope identifier so the consent UI can render human-friendly prompts
// without leaking scope strings to end users.
//
// Unknown scopes fall through to the raw identifier — that surfaces in QA so
// a follow-up adds a localized label rather than silently hiding scopes.
var scopeDescriptions = map[string]string{
	"openid":         "知晓你的身份编号",
	"profile":        "读取你的姓名、头像、用户名等基本资料",
	"email":          "读取你的邮箱地址",
	"phone":          "读取你的手机号",
	"groups":         "读取你所属的用户组",
	"offline_access": "在你离线时继续访问 (颁发 refresh_token)",
	"address":        "读取你的地址信息",
}

func registerConsentRoutes(rg *gin.RouterGroup, h *consentHandler) {
	c := rg.Group("/consent")
	{
		c.GET("/preview", h.preview)   // app + scope info for the consent prompt
		c.POST("", h.grant)            // user clicks 同意
		c.GET("/granted", h.list)      // 我的授权列表
		c.DELETE("/:app_id", h.revoke) // 撤销授权
	}
}

// preview returns the app + scope info needed to render /consent.
func (h *consentHandler) preview(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}
	appID, err := parseID(c.Query("app_id"))
	if err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid app_id")
		return
	}
	// Gate before any metadata is read: the prompt returns name, logo and scope
	// labels, so an ungated preview let a signed-in user enumerate apps they
	// have no access to. Fail closed when no querier is wired. An unknown app
	// id matches no rule and so answers 403 too — no existence oracle.
	if h.queryier == nil {
		response.Forbidden(c, errcode.NumAccessDenied, "not authorized for this app")
		return
	}
	allowed, aerr := h.queryier.CanAccessApp(c.Request.Context(), userID, appID, h.tenantID)
	if aerr != nil || !allowed {
		if aerr != nil {
			response.InternalError(c, "failed to check app access", aerr)
			return
		}
		response.Forbidden(c, errcode.NumAccessDenied, "not authorized for this app")
		return
	}
	scopesQ := c.QueryArray("scope")
	if len(scopesQ) == 0 {
		scopesQ = splitSpaceSep(c.Query("scopes"))
	}

	app, err := h.queryier.GetApp(c.Request.Context(), appID)
	if err != nil || app == nil {
		response.NotFound(c, errcode.NumNotFound, "app not found")
		return
	}

	var declared map[string]string
	if l, ok := h.queryier.(ConsentScopeLabeler); ok {
		// Labels only improve the prompt; a lookup failure falls back to raw
		// names rather than hiding the page.
		declared, _ = l.ScopeLabels(c.Request.Context(), appID, scopesQ)
	}
	items := make([]gin.H, 0, len(scopesQ))
	for _, s := range scopesQ {
		label := scopeDescriptions[s]
		if label == "" {
			label = declared[s]
		}
		if label == "" {
			label = s
		}
		items = append(items, gin.H{"scope": s, "label": label})
	}

	response.OK(c, gin.H{
		"app":    app,
		"scopes": items,
	})
}

// authorizeApp answers whether userID may act on appID, writing the refusal
// response itself and reporting false when it did. Same gate and same shape as
// preview: fail closed with no querier, and an unknown app id is a 403 too so
// there is no existence oracle.
func (h *consentHandler) authorizeApp(c *gin.Context, userID, appID int64) bool {
	if h.queryier == nil {
		response.Forbidden(c, errcode.NumAccessDenied, "not authorized for this app")
		return false
	}
	allowed, err := h.queryier.CanAccessApp(c.Request.Context(), userID, appID, h.tenantID)
	if err != nil {
		response.InternalError(c, "failed to check app access", err)
		return false
	}
	if !allowed {
		response.Forbidden(c, errcode.NumAccessDenied, "not authorized for this app")
		return false
	}
	return true
}

// grant records the user's affirmative consent and returns 200 so the SPA
// can redirect back to /protocol/oidc/authorize?... to resume the flow.
//
// Path: POST /api/v1/portal/consent { app_id, scopes[] }
func (h *consentHandler) grant(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}
	var req struct {
		AppID    int64    `json:"app_id,string" binding:"required"`
		Scopes   []string `json:"scopes"`
		ReturnTo string   `json:"return_to" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid request body")
		return
	}
	// The SPA validates return_to before sending it, but the front end is not
	// a security boundary and this handler decorates the value with a freshly
	// minted confirmation token before handing it back to be navigated to.
	//
	// Shape only, not origin: the legitimate destination is a protocol-replay
	// URL on the issuer, and the issuer is an admin-editable runtime setting,
	// so an allow-list assembled here would reject legitimate logins whenever
	// it disagreed with the value that generated the URL. This rejects what is
	// hostile regardless of origin — javascript:/data:, control characters,
	// protocol-relative and backslash smuggles, userinfo.
	if _, err := saferedirect.ValidateShape(req.ReturnTo); err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid return_to")
		return
	}
	// app_id comes from the body, so gate it before any side effect: without
	// this any signed-in user could plant a consent row — and mint a
	// login-confirmation token — for an app they have no access to. Stays after
	// the shape check so a hostile return_to still answers 400.
	if !h.authorizeApp(c, userID, req.AppID) {
		return
	}
	// Record the scope grant. Empty for non-OIDC confirmations (SAML/CAS carry
	// no scopes) — the login confirmation itself is what matters there.
	if len(req.Scopes) > 0 {
		if _, err := h.consentSvc.Grant(c.Request.Context(), h.tenantID, userID, req.AppID, req.Scopes); err != nil {
			response.InternalError(c, "failed to record consent", err)
			return
		}
	}
	// Mint the one-time confirm token and hand back the protocol replay URL with
	// it appended, so the SPA redirects there and /authorize (or /sso, /login)
	// consumes it once and proceeds without re-confirming.
	redirect := req.ReturnTo
	if h.confirm != nil {
		tok, err := h.confirm.Issue(c.Request.Context(), userID, req.AppID)
		if err != nil {
			response.InternalError(c, "failed to issue confirmation", err)
			return
		}
		sep := "?"
		if strings.Contains(redirect, "?") {
			sep = "&"
		}
		redirect += sep + "sso_confirm=" + url.QueryEscape(tok)
	}
	if h.bus != nil {
		h.bus.Publish(c.Request.Context(), event.Event{
			Type: event.OIDCConsentGranted,
			Payload: map[string]any{
				"user_id": userID, "tenant_id": h.tenantID,
				"app_id": req.AppID, "scope": req.Scopes,
			},
		})
	}
	response.OK(c, gin.H{"redirect": redirect})
}

// list returns the user's active consents for "my authorizations" page.
func (h *consentHandler) list(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}
	rows, err := h.consentSvc.ListByUser(c.Request.Context(), h.tenantID, userID)
	if err != nil {
		response.InternalError(c, "failed to list consents", err)
		return
	}
	out := make([]gin.H, 0, len(rows))
	for _, r := range rows {
		// The row is the user's own record, so it stays listed either way — but
		// the app metadata is gated like preview/grant/revoke. A grant recorded
		// before that gate existed, or one whose app access policy was revoked
		// afterwards, must not keep echoing an app the user cannot reach.
		// Withheld on every unknown: no querier wired, or a failed check.
		var app *ConsentApp
		if h.queryier != nil {
			if allowed, aerr := h.queryier.CanAccessApp(c.Request.Context(), userID, r.AppID, h.tenantID); aerr == nil && allowed {
				app, _ = h.queryier.GetApp(c.Request.Context(), r.AppID)
			}
		}
		out = append(out, gin.H{
			"app_id":     strconv.FormatInt(r.AppID, 10),
			"app":        app,
			"scopes":     []string(r.Scopes),
			"granted_at": r.GrantedAt,
		})
	}
	response.OK(c, out)
}

// revoke drops the consent for a specific app so the next /authorize will
// re-prompt. Idempotent.
func (h *consentHandler) revoke(c *gin.Context) {
	userID, ok := authn.GetUserID(c)
	if !ok {
		response.Unauthorized(c, errcode.NumUnauthenticated, "not authenticated")
		return
	}
	appID, err := parseID(c.Param("app_id"))
	if err != nil {
		response.BadRequest(c, errcode.NumBadRequest, "invalid app_id")
		return
	}
	// app_id comes from the path — gate it like grant does.
	if !h.authorizeApp(c, userID, appID) {
		return
	}
	if err := h.consentSvc.Revoke(c.Request.Context(), h.tenantID, userID, appID); err != nil {
		response.InternalError(c, "failed to revoke consent", err)
		return
	}
	if h.bus != nil {
		h.bus.Publish(c.Request.Context(), event.Event{
			Type: event.OIDCConsentRevoked,
			Payload: map[string]any{
				"user_id": userID, "tenant_id": h.tenantID, "app_id": appID,
			},
		})
	}
	response.OK(c, nil)
}

func splitSpaceSep(s string) []string {
	out := []string{}
	cur := []byte{}
	flush := func() {
		if len(cur) > 0 {
			out = append(out, string(cur))
			cur = cur[:0]
		}
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == ' ' || ch == '+' {
			flush()
			continue
		}
		cur = append(cur, ch)
	}
	flush()
	return out
}
