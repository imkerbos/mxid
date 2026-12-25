package dashboard

import (
	"context"
	"time"

	"github.com/imkerbos/mxid/pkg/event"
	"gorm.io/gorm"
)

// Service builds the dashboard Overview by aggregating the audit log and a
// handful of entity tables. It is a read-only reporting module: it reads
// across domain tables directly (by table name) rather than going through
// each domain repo, which is the conventional trade-off for analytics code —
// it keeps the hot aggregation path in one place without a fan-out of
// cross-domain service calls.
type Service struct {
	db *gorm.DB
	// sessionCounter returns the count of live sessions. Injected from main
	// (backed by the redis session manager) because session state lives in
	// redis, not the DB. nil → ActiveSessions reported as 0.
	sessionCounter func(ctx context.Context) int64
	// mailEnabled reports whether outgoing mail is switched on. Injected because
	// the setting is stored encrypted alongside the SMTP credentials, which this
	// package must never see. nil → reported as unknown.
	mailEnabled func(ctx context.Context, tenantID int64) (bool, error)
	now         func() time.Time
}

// NewService creates a dashboard service over the given DB handle.
func NewService(db *gorm.DB) *Service {
	return &Service{db: db, now: time.Now}
}

// SetSessionCounter wires the live-session count source.
func (s *Service) SetSessionCounter(fn func(ctx context.Context) int64) {
	s.sessionCounter = fn
}

// SetMailEnabledCheck wires the outgoing-mail switch.
func (s *Service) SetMailEnabledCheck(fn func(ctx context.Context, tenantID int64) (bool, error)) {
	s.mailEnabled = fn
}

// Query selects what one Overview call reports.
type Query struct {
	RangeDays int            // civil days covered, today included
	Location  *time.Location // zone the days are counted in; nil = UTC
	// FailureDetails includes the accounts and addresses behind failed logins.
	// Set only for a caller allowed to read the audit log.
	FailureDetails bool
}

// Overview aggregates every dashboard metric for one tenant. A single call
// issues several small grouped queries, each bounded by the window.
func (s *Service) Overview(ctx context.Context, tenantID int64, q Query) (*Overview, error) {
	if q.RangeDays <= 0 {
		q.RangeDays = 7
	}
	if q.Location == nil {
		q.Location = time.UTC
	}
	w := newWindow(s.now(), q.Location, q.RangeDays)

	ov := &Overview{Counts: Counts{AppsByProtocol: []NameValue{}}, RangeDays: q.RangeDays, Timezone: q.Location.String(), GeneratedAt: w.now}

	if err := s.fillCounts(ctx, tenantID, w.start, &ov.Counts); err != nil {
		return nil, err
	}
	if err := s.fillLogins(ctx, tenantID, w, ov); err != nil {
		return nil, err
	}
	if err := s.fillActiveUsers(ctx, tenantID, w, &ov.Auth); err != nil {
		return nil, err
	}
	var err error
	if ov.AuthMethods, err = s.distribution(ctx, tenantID, w.start,
		"COALESCE(detail->>'auth_type','unknown')", event.LoginSuccess, 8); err != nil {
		return nil, err
	}
	if ov.GeoTop, err = s.geoTop(ctx, tenantID, w); err != nil {
		return nil, err
	}
	if ov.TopApps, err = s.topApps(ctx, tenantID, w); err != nil {
		return nil, err
	}
	if err := s.fillSecurity(ctx, tenantID, w.start, &ov.Security); err != nil {
		return nil, err
	}
	if err := s.fillLoginFailures(ctx, tenantID, w, q.FailureDetails, &ov.LoginFailures); err != nil {
		return nil, err
	}
	if err := s.fillDormant(ctx, tenantID, w, &ov.Dormant); err != nil {
		return nil, err
	}
	if ov.MFAMethods, err = s.mfaMethods(ctx, tenantID); err != nil {
		return nil, err
	}
	if err := s.fillTodo(ctx, tenantID, &ov.Todo); err != nil {
		return nil, err
	}
	if err := s.fillHealth(ctx, tenantID, &ov.Health); err != nil {
		return nil, err
	}
	return ov, nil
}

func (s *Service) fillCounts(ctx context.Context, tenantID int64, rangeStart time.Time, c *Counts) error {
	db := s.db.WithContext(ctx)

	// mxid_user is queried via .Table() so GORM's soft-delete scope does not
	// auto-apply — users stay soft-deleted (unlike the now hard-deleted config
	// entities), so filter deleted_at explicitly or the counts include them.
	if err := db.Table("mxid_user").Where("tenant_id = ? AND deleted_at IS NULL", tenantID).Count(&c.Users).Error; err != nil {
		return err
	}
	if err := db.Table("mxid_user").Where("tenant_id = ? AND status = ? AND deleted_at IS NULL", tenantID, statusActive).Count(&c.UsersActive).Error; err != nil {
		return err
	}
	if err := db.Table("mxid_user").Where("tenant_id = ? AND created_at >= ? AND deleted_at IS NULL", tenantID, rangeStart).Count(&c.NewUsers).Error; err != nil {
		return err
	}
	// Apps: tenant-owned OR shared (tenant_id IS NULL is visible everywhere).
	// deleted_at IS NULL on every count below: these are .Table() lookups, which
	// bypass GORM's soft-delete scope (it keys off the model type), so a deleted
	// row stays in the figure until it is excluded by hand.
	if err := db.Table("mxid_app").Where("(tenant_id = ? OR tenant_id IS NULL) AND deleted_at IS NULL", tenantID).Count(&c.Apps).Error; err != nil {
		return err
	}
	if err := db.Table("mxid_app").
		Select("protocol AS name, count(*) AS value").
		Where("(tenant_id = ? OR tenant_id IS NULL) AND deleted_at IS NULL", tenantID).
		Group("protocol").Order("value DESC").
		Scan(&c.AppsByProtocol).Error; err != nil {
		return err
	}
	if err := db.Table("mxid_organization").Where("tenant_id = ? AND deleted_at IS NULL", tenantID).Count(&c.Orgs).Error; err != nil {
		return err
	}
	if err := db.Table("mxid_user_group").Where("tenant_id = ? AND deleted_at IS NULL", tenantID).Count(&c.Groups).Error; err != nil {
		return err
	}
	if err := db.Table("mxid_external_idp").Where("tenant_id = ? AND deleted_at IS NULL", tenantID).Count(&c.IdentitySources).Error; err != nil {
		return err
	}
	// MFA-enrolled = distinct ACTIVE users in this tenant with a verified factor.
	// The status filter has to match UsersActive above, which is the
	// denominator: counting a disabled account here produced a coverage figure
	// over 100%, padding the numerator with people who cannot sign in at all.
	// The metric answers "of the people who could log in, how many hold a
	// second factor", so a locked or disabled account belongs on neither side.
	//
	// A passkey is a second factor too, so a passkey-only user is covered. The
	// passkey table carries its own tenant_id and is scoped by it as well.
	if err := db.Table("mxid_user AS u").
		Where("u.tenant_id = ? AND u.status = ? AND u.deleted_at IS NULL", tenantID, statusActive).
		Where("(EXISTS (SELECT 1 FROM mxid_user_mfa m WHERE m.user_id = u.id AND m.verified = true) "+
			"OR EXISTS (SELECT 1 FROM mxid_user_passkey p WHERE p.user_id = u.id AND p.tenant_id = ?))", tenantID).
		Count(&c.MFAEnrolled).Error; err != nil {
		return err
	}
	if c.UsersActive > 0 {
		c.MFACoverage = float64(c.MFAEnrolled) / float64(c.UsersActive)
	}
	if s.sessionCounter != nil {
		c.ActiveSessions = s.sessionCounter(ctx)
	}
	return nil
}

// distribution groups successful logins by an arbitrary SQL expression
// (auth_type, …) into the top-N label/count pairs.
func (s *Service) distribution(ctx context.Context, tenantID int64, rangeStart time.Time, expr, eventType string, limit int) ([]NameValue, error) {
	out := []NameValue{}
	err := s.db.WithContext(ctx).Table("mxid_audit_log").
		Select(expr+" AS name, count(*) AS value").
		Where("tenant_id = ? AND event_type = ? AND created_at >= ?", tenantID, eventType, rangeStart).
		Group("name").Order("value DESC").Limit(limit).Scan(&out).Error
	return out, err
}

// AuditExportRow is a flat projection of an audit row for CSV export.
type AuditExportRow struct {
	CreatedAt    time.Time `gorm:"column:created_at"`
	EventType    string    `gorm:"column:event_type"`
	EventStatus  int       `gorm:"column:event_status"`
	ActorName    *string   `gorm:"column:actor_name"`
	ResourceType *string   `gorm:"column:resource_type"`
	ResourceID   *int64    `gorm:"column:resource_id"`
	IP           *string   `gorm:"column:ip"`
	GeoCountry   *string   `gorm:"column:geo_country"`
}

// ExportAudit returns the tenant's audit rows since `since`, newest first,
// capped to keep a single CSV download bounded.
func (s *Service) ExportAudit(ctx context.Context, tenantID int64, since time.Time) ([]AuditExportRow, error) {
	var rows []AuditExportRow
	err := s.db.WithContext(ctx).Table("mxid_audit_log").
		Select("created_at, event_type, event_status, actor_name, resource_type, resource_id, ip, geo_country").
		Where("tenant_id = ? AND created_at >= ?", tenantID, since).
		Order("created_at DESC").Limit(50000).Scan(&rows).Error
	return rows, err
}

func (s *Service) fillSecurity(ctx context.Context, tenantID int64, rangeStart time.Time, p *SecurityPanel) error {
	db := s.db.WithContext(ctx)
	count := func(eventType string, dst *int64) error {
		return db.Table("mxid_audit_log").
			Where("tenant_id = ? AND event_type = ? AND created_at >= ?", tenantID, eventType, rangeStart).
			Count(dst).Error
	}
	if err := count(event.LoginRisk, &p.RiskEvents); err != nil {
		return err
	}
	if err := count(event.UserLocked, &p.LockedUsers); err != nil {
		return err
	}
	if err := count(event.OIDCTokenReuse, &p.TokenReuse); err != nil {
		return err
	}
	if err := count(event.UserSuperAdminGrant, &p.SuperAdminGrants); err != nil {
		return err
	}
	if err := count(event.UserPIIView, &p.PIIViews); err != nil {
		return err
	}

	secTypes := []string{event.LoginRisk, event.UserLocked, event.OIDCTokenReuse, event.UserSuperAdminGrant, event.UserPIIView}
	type row struct {
		CreatedAt time.Time `gorm:"column:created_at"`
		EventType string    `gorm:"column:event_type"`
		ActorID   *int64    `gorm:"column:actor_id"`
		ActorName *string   `gorm:"column:actor_name"`
		IP        *string   `gorm:"column:ip"`
	}
	var rows []row
	if err := db.Table("mxid_audit_log").
		Select("created_at, event_type, actor_id, actor_name, ip").
		Where("tenant_id = ? AND event_type IN ? AND created_at >= ?", tenantID, secTypes, rangeStart).
		Order("created_at DESC").Limit(10).Scan(&rows).Error; err != nil {
		return err
	}
	p.Recent = make([]SecurityEvent, 0, len(rows))
	for _, r := range rows {
		p.Recent = append(p.Recent, SecurityEvent{
			Time:      r.CreatedAt,
			EventType: r.EventType,
			Actor:     deref(r.ActorName),
			ActorID:   r.ActorID,
			IP:        deref(r.IP),
		})
	}
	return nil
}
