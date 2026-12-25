package authz

import (
	"context"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/response"
	"github.com/imkerbos/mxid/pkg/tenantctx"
)

// Caller is the authenticated caller of a request with their effective
// permissions resolved, for guards that compare them with something else.
type Caller struct {
	svc      *Service
	tenantID int64
	userID   int64
	perms    map[string]struct{}
}

// CallerFrom resolves the caller of the request. The second value is the
// refusal reason, "" when resolved. Fails closed: no engine, no identity and a
// failed lookup all refuse.
func CallerFrom(c *gin.Context) (*Caller, string) {
	svc := FromContext(c)
	if svc == nil {
		return nil, "authz engine unavailable"
	}
	userID := userIDFromCtx(c)
	if userID == 0 {
		return nil, "caller not authenticated"
	}
	tenantID := tenantctx.FromContext(c, 0)
	perms, err := svc.PermissionsForUser(c.Request.Context(), tenantID, userID)
	if err != nil {
		return nil, "caller permission lookup failed"
	}
	return &Caller{svc: svc, tenantID: tenantID, userID: userID, perms: perms}, ""
}

// IsSuperAdmin reports whether the caller holds the wildcard.
func (a *Caller) IsSuperAdmin() bool {
	_, ok := a.perms["*"]
	return ok
}

// Grant is what one role binding hands to its subject: the role's permission
// codes, and where they apply (nil Scope = everywhere).
type Grant struct {
	Permissions []string
	Scope       *ScopeTarget
}

// GrantGap says why a caller may not hand out a grant. Permission names the
// first code in the way; only show it to someone who can read the role anyway.
type GrantGap struct {
	Reason     string
	Permission string
}

// GrantGap applies the role-grant rule: you may only hand out permissions you
// hold yourself, within the scope you hold them. Returns nil when the caller
// covers the grant.
//
// Known limit: a Grant with no Scope is not compared with the scope the caller
// holds its permissions in, because scopeCovers treats a nil target as covered.
// An admin limited to one org therefore passes for a global grant of the same
// permissions. Fixing it means inverting that default for every call site.
func (a *Caller) GrantGap(ctx context.Context, g Grant) *GrantGap {
	if a.IsSuperAdmin() {
		return nil
	}
	for _, p := range g.Permissions {
		if _, ok := a.perms[p]; !ok {
			return &GrantGap{Reason: "cannot grant permission you do not hold", Permission: p}
		}
	}
	for _, p := range g.Permissions {
		if ok, err := a.svc.Check(ctx, a.tenantID, a.userID, p, g.Scope); err != nil || !ok {
			return &GrantGap{Reason: "scope of grant exceeds your own", Permission: p}
		}
	}
	return nil
}

// CarriedGrants returns what the active role bindings on the given groups or
// orgs hand to their members, one Grant per binding. Injected into the group
// and org domains so they do not import the permission domain.
type CarriedGrants func(ctx context.Context, tenantID int64, ids ...int64) ([]Grant, error)

// MayJoin reports whether the caller may put users into the given groups or
// orgs. Members inherit the roles bound there, so adding one is granting those
// roles and follows the same rule. Subjects that carry no role always pass.
// Reports false once it has written the 403; what names the subject in it.
//
// The caller adding themselves gets no exemption: that IS the escalation.
func MayJoin(c *gin.Context, lookup CarriedGrants, tenantID int64, what string, ids ...int64) bool {
	grants, ok := carried(c, lookup, tenantID, ids)
	if !ok {
		return false
	}
	if len(grants) == 0 {
		return true
	}
	caller, reason := CallerFrom(c)
	if reason != "" {
		response.Forbidden(c, errcode.NumForbiddenScope, reason)
		return false
	}
	for _, g := range grants {
		if caller.GrantGap(c.Request.Context(), g) != nil {
			// No permission code here, as in AdministerTargetDenial.
			response.Forbidden(c, errcode.NumForbiddenScope, "this "+what+" carries a role you may not grant")
			return false
		}
	}
	return true
}

// MayTakeRule reports whether a group may be given an automatic membership
// rule. One that carries a role may not, whoever asks: rules match on
// attributes users can edit themselves (display name), so no check on the
// operator can keep the role from an ordinary user.
func MayTakeRule(c *gin.Context, lookup CarriedGrants, tenantID, groupID int64) bool {
	grants, ok := carried(c, lookup, tenantID, []int64{groupID})
	if !ok {
		return false
	}
	if len(grants) > 0 {
		response.Forbidden(c, errcode.NumForbiddenScope, "this group carries a role, so its members cannot be set by a rule")
		return false
	}
	return true
}

func carried(c *gin.Context, lookup CarriedGrants, tenantID int64, ids []int64) ([]Grant, bool) {
	if lookup == nil {
		response.Forbidden(c, errcode.NumForbiddenScope, "carried role lookup unavailable")
		return nil, false
	}
	grants, err := lookup(c.Request.Context(), tenantID, ids...)
	if err != nil {
		response.Forbidden(c, errcode.NumForbiddenScope, "carried role lookup failed")
		return nil, false
	}
	return grants, true
}
