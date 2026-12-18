package app

// OIDC-related adapter shims. These bridge the protocol/oidc package
// (which intentionally has no business-domain imports) to concrete
// services defined under internal/domain/*. Kept in a separate file so
// the main wiring stays readable.

import (
	"context"
	"errors"

	"github.com/gin-gonic/gin"
	"github.com/imkerbos/mxid/internal/bootstrap"
	appdomain "github.com/imkerbos/mxid/internal/domain/app"
	"github.com/imkerbos/mxid/internal/domain/appaccess"
	"github.com/imkerbos/mxid/internal/domain/approle"
	"github.com/imkerbos/mxid/pkg/tenantctx"
	"go.uber.org/zap"
	"gorm.io/gorm"
)

// logResolveErr surfaces a REAL query failure from a label/subject resolver. A
// plain not-found is expected (the entity was deleted → renders as unknown) and
// is ignored; any other error is how the "(未知)" bug hid — a swallowed DB error
// silently returned an empty name. Log it so the next occurrence is diagnosable.
func logResolveErr(app *bootstrap.App, table string, id int64, err error) {
	if err == nil || errors.Is(err, gorm.ErrRecordNotFound) || app.Logger == nil {
		return
	}
	app.Logger.Warn("subject resolve query failed; renders as unknown",
		zap.String("table", table), zap.Int64("id", id), zap.Error(err))
}

// Tenant predicates for the .Table() label lookups below.
//
// ownedByTenantOrShared exists because mxid_app is not plainly tenant-owned: a
// globally-shared app has tenant_id NULL and is visible from every tenant
// (migration 000018 dropped the NOT NULL for exactly this). The tenantscope
// plugin applies that rule automatically for model-typed queries via
// appdomain.App.TenantScopePredicate; a .Table() query has to repeat it, and
// scoping mxid_app with a plain equality silently hides every shared app —
// which is the "(未知)" rendering this file's scan structs already exist to
// prevent.
const (
	ownedByTenant         = "tenant_id = ?"
	ownedByTenantOrShared = "tenant_id = ? OR tenant_id IS NULL"
)

// scopeToTenant appends the given tenant predicate when the caller has a
// request tenant.
//
// These resolvers query with .Table() against anonymous scan structs, which the
// tenantscope plugin cannot see — it keys off the model type, and these types
// deliberately do not implement TenantScoped() because some call paths (logout
// terminators, background jobs) have no request tenant at all and must still
// resolve a label.
//
// That combination made them a cross-tenant label oracle: any id, from anywhere,
// resolved to a name. Adding the predicate only when a tenant is actually known
// closes the oracle for request-bound callers without breaking the tenant-less
// paths, which stay exactly as unscoped as they have to be.
func scopeToTenant(c *gin.Context, q *gorm.DB, predicate string) *gorm.DB {
	if c == nil {
		return q
	}
	if tid := tenantctx.FromContext(c, 0); tid > 0 {
		return q.Where(predicate, tid)
	}
	return q
}

// appProtocolResolver adapts the app domain service to access.ProtocolResolver:
// given an app id, it returns the app's SSO protocol ("oidc"|"saml"|"cas") so
// the CompositeTerminator can pick the matching downstream-logout handler.
type appProtocolResolver struct{ svc *appdomain.Service }

func (r appProtocolResolver) ProtocolForApp(ctx context.Context, appID int64) (string, error) {
	application, err := r.svc.GetByID(ctx, appID)
	if err != nil {
		return "", err
	}
	return application.Protocol, nil
}

type oidcAccessAdapter struct{ svc *appaccess.Service }

func (a *oidcAccessAdapter) CheckAppAccess(ctx context.Context, userID, appID, tenantID int64) (bool, string, error) {
	dec, err := a.svc.CanAccess(ctx, userID, appID, tenantID)
	if err != nil {
		return false, "", err
	}
	return dec.Allowed, dec.Reason, nil
}

type oidcAppRolesAdapter struct{ svc *approle.Service }

func (a *oidcAppRolesAdapter) ResolveAppRoles(ctx context.Context, userID, appID, tenantID int64) ([]string, error) {
	return a.svc.ResolveCodes(ctx, userID, appID, tenantID)
}

// ResolveAppRoleSAMLValues serves the SAML bridge, which emits a role's
// saml_value in place of its code where one is set.
func (a *oidcAppRolesAdapter) ResolveAppRoleSAMLValues(ctx context.Context, userID, appID, tenantID int64) ([]string, error) {
	return a.svc.ResolveSAMLValues(ctx, userID, appID, tenantID)
}

type accessMatcher struct{ app *bootstrap.App }

func newAccessMatcher(app *bootstrap.App) *accessMatcher { return &accessMatcher{app: app} }

func (m *accessMatcher) UserInGroup(ctx context.Context, userID, groupID int64) (bool, error) {
	var n int64
	err := m.app.DB.WithContext(ctx).Table("mxid_user_group_member").
		Where("user_id = ? AND group_id = ?", userID, groupID).Count(&n).Error
	return n > 0, err
}

func (m *accessMatcher) UserInOrg(ctx context.Context, userID, orgID int64) (bool, error) {
	const q = `SELECT COUNT(*) FROM mxid_user_org uo INNER JOIN mxid_organization o ON o.id = uo.org_id AND o.deleted_at IS NULL WHERE uo.user_id = ? AND (o.id = ? OR o.path <@ (SELECT path FROM mxid_organization WHERE id = ?))`
	var n int64
	err := m.app.DB.WithContext(ctx).Raw(q, userID, orgID, orgID).Scan(&n).Error
	return n > 0, err
}

func (m *accessMatcher) UserHasRole(ctx context.Context, userID, roleID int64) (bool, error) {
	var n int64
	// Only ACTIVE, UNEXPIRED bindings grant role-based app access. JIT (access
	// domain) hands out time-bound bindings; without the status/expires_at guard
	// an expired or disabled elevation would keep matching role-subject access
	// policies — a permanent privilege leak whenever the JIT expiry sweeper is
	// not the leader or has crashed. Mirrors EffectiveBindingsForUser's filter.
	err := m.app.DB.WithContext(ctx).Table("mxid_role_binding").
		Where("role_id = ? AND subject_type = 'user' AND subject_id = ? AND status = 1 AND (expires_at IS NULL OR expires_at > NOW())", roleID, userID).
		Count(&n).Error
	return n > 0, err
}

// accessSubjectMatcher adapts *accessMatcher (UserInGroup/UserInOrg/UserHasRole
// returning (bool, error), tenant-agnostic) to the JIT access package's
// access.SubjectMatcher interface (tenant-scoped, error-swallowing bool). The
// underlying membership tables are not tenant-partitioned in CE, so tenantID is
// accepted for interface compatibility but not used in the lookup; a lookup
// error is treated as "no match" (fail-closed), matching the appaccess posture.
type accessSubjectMatcher struct{ m *accessMatcher }

func newAccessSubjectMatcher(app *bootstrap.App) *accessSubjectMatcher {
	return &accessSubjectMatcher{m: newAccessMatcher(app)}
}

func (a *accessSubjectMatcher) UserInGroup(ctx context.Context, _ /*tenantID*/, userID, groupID int64) bool {
	ok, err := a.m.UserInGroup(ctx, userID, groupID)
	return err == nil && ok
}

func (a *accessSubjectMatcher) UserInOrg(ctx context.Context, _ /*tenantID*/, userID, orgID int64) bool {
	ok, err := a.m.UserInOrg(ctx, userID, orgID)
	return err == nil && ok
}

func (a *accessSubjectMatcher) UserHasRole(ctx context.Context, _ /*tenantID*/, userID, roleID int64) bool {
	ok, err := a.m.UserHasRole(ctx, userID, roleID)
	return err == nil && ok
}

type appLabelResolver struct{ app *bootstrap.App }

func newAppLabelResolver(app *bootstrap.App) *appLabelResolver { return &appLabelResolver{app: app} }

// nameCodeRow / userNameRow are GORM scan targets carrying EXPLICIT gorm column
// tags. They must never rely on field-name→column inference: the EE binary is
// built with garble, which renames struct fields, so an untagged field silently
// scans as empty (this shipped as the access-policy "(未知)" bug). They also
// deliberately do NOT implement TenantScoped() — these label lookups run without
// a request tenant in context and must bypass the tenantscope plugin.
type nameCodeRow struct {
	Name string `gorm:"column:name"`
	Code string `gorm:"column:code"`
}

type userNameRow struct {
	Username    string `gorm:"column:username"`
	DisplayName string `gorm:"column:display_name"`
}

func (r *appLabelResolver) App(c *gin.Context, id int64) (string, string) {
	var row nameCodeRow
	q := scopeToTenant(c, r.app.DB.Table("mxid_app").Where("id = ? AND deleted_at IS NULL", id), ownedByTenantOrShared)
	logResolveErr(r.app, "mxid_app", id, q.Take(&row).Error)
	return row.Name, row.Code
}

func (r *appLabelResolver) AppGroup(c *gin.Context, id int64) (string, string) {
	var row nameCodeRow
	q := scopeToTenant(c, r.app.DB.Table("mxid_app_group").Where("id = ? AND deleted_at IS NULL", id), ownedByTenant)
	logResolveErr(r.app, "mxid_app_group", id, q.Take(&row).Error)
	return row.Name, row.Code
}

type accessSubjectResolver struct{ app *bootstrap.App }

func newAccessSubjectResolver(app *bootstrap.App) *accessSubjectResolver {
	return &accessSubjectResolver{app: app}
}

func (r *accessSubjectResolver) Resolve(c *gin.Context, subjectType string, id int64) (string, string) {
	switch subjectType {
	case appaccess.SubjectUser:
		var row userNameRow
		q := scopeToTenant(c, r.app.DB.Table("mxid_user").
			Select("username, COALESCE(display_name, '') as display_name").
			Where("id = ?", id), ownedByTenant)
		logResolveErr(r.app, "mxid_user", id, q.Take(&row).Error)
		if row.DisplayName != "" {
			return row.DisplayName, row.Username
		}
		return row.Username, row.Username
	case appaccess.SubjectGroup:
		var row nameCodeRow
		q := scopeToTenant(c, r.app.DB.Table("mxid_user_group").Where("id = ? AND deleted_at IS NULL", id), ownedByTenant)
		logResolveErr(r.app, "mxid_user_group", id, q.Take(&row).Error)
		return row.Name, row.Code
	case appaccess.SubjectOrg:
		var row nameCodeRow
		q := scopeToTenant(c, r.app.DB.Table("mxid_organization").Where("id = ? AND deleted_at IS NULL", id), ownedByTenant)
		logResolveErr(r.app, "mxid_organization", id, q.Take(&row).Error)
		return row.Name, row.Code
	case appaccess.SubjectRole:
		var row nameCodeRow
		q := scopeToTenant(c, r.app.DB.Table("mxid_role").Where("id = ? AND deleted_at IS NULL", id), ownedByTenant)
		logResolveErr(r.app, "mxid_role", id, q.Take(&row).Error)
		return row.Name, row.Code
	}
	return "", ""
}
