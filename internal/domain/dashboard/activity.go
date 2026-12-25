package dashboard

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/imkerbos/mxid/pkg/event"
	"gorm.io/gorm"
)

// userActivityEvents are the events that show a person using the product.
//
// Login alone undercounts: somebody whose session is still open reaches apps
// all day without signing in again. Token refresh is left out because clients
// refresh on a timer with nobody present, and token exchange because a service
// performs it. SAML and CAS publish no issuance event, so a sign-in to such an
// app within an open session is invisible here unless it started from the
// portal.
var userActivityEvents = []string{event.LoginSuccess, event.AppLaunched, event.OIDCTokenIssued}

// appUsageEvents are the events that show an app being used.
var appUsageEvents = []string{event.AppLaunched, event.OIDCTokenIssued}

// Token issuance rows written before the actor and resource columns were filled
// carry the ids only in detail, hence the fallbacks. Ids in detail are strings
// past 2^53 and numbers below it, so both sides are compared as text.
const (
	userKeyExpr = "COALESCE(CAST(NULLIF(actor_id, 0) AS TEXT), NULLIF(CAST(detail->>'user_id' AS TEXT), ''))"
	appKeyExpr  = "COALESCE(CAST(resource_id AS TEXT), NULLIF(CAST(detail->>'app_id' AS TEXT), ''))"
)

const (
	dormantDays   = 30 // period without activity that makes an account or app dormant
	topAppsLimit  = 8
	reasonsLimit  = 8
	failuresLimit = 5
)

// slotSeconds is the granularity logins are grouped at in SQL. Every current
// zone offset is a multiple of 15 minutes, so each slot falls entirely inside
// one local hour and one local day and Go can place it in the caller's zone.
// That keeps the zone out of the SQL altogether.
const slotSeconds = 15 * 60

// slotExpr is the SQL for a row's slot number since the Unix epoch.
func slotExpr(db *gorm.DB) string {
	epoch := "FLOOR(EXTRACT(EPOCH FROM created_at) / "
	if db.Name() == "sqlite" { // unit tests
		epoch = "(CAST(strftime('%s', created_at) AS INTEGER) / "
	}
	return "CAST(" + epoch + strconv.Itoa(slotSeconds) + ") AS BIGINT)"
}

// fillLogins derives every login figure from one grouped query: today's count,
// the window totals, the trend, the hour histogram and the previous period.
// Sharing the rows is what makes the "today" card equal the last trend point.
func (s *Service) fillLogins(ctx context.Context, tenantID int64, w window, ov *Overview) error {
	type row struct {
		EventType string `gorm:"column:event_type"`
		Slot      int64  `gorm:"column:slot"`
		Value     int64  `gorm:"column:value"`
	}
	var rows []row
	db := s.db.WithContext(ctx)
	if err := db.Table("mxid_audit_log").
		Select("event_type, "+slotExpr(db)+" AS slot, count(*) AS value").
		Where("tenant_id = ? AND event_type IN ? AND created_at >= ? AND created_at < ?",
			tenantID, []string{event.LoginSuccess, event.LoginFailed}, w.prevStart, w.end).
		Group("event_type, slot").Scan(&rows).Error; err != nil {
		return err
	}

	dates := w.dates()
	ov.LoginTrend = make([]TrendPoint, len(dates))
	index := make(map[string]int, len(dates))
	for i, d := range dates {
		ov.LoginTrend[i].Date = d
		index[d] = i
	}
	ov.LoginByHour = make([]HourPoint, 24)
	for h := range ov.LoginByHour {
		ov.LoginByHour[h].Hour = h
	}

	a := &ov.Auth
	for _, r := range rows {
		at := time.Unix(r.Slot*slotSeconds, 0)
		success := r.EventType == event.LoginSuccess
		if at.Before(w.start) {
			if success {
				a.Previous.LoginSuccess += r.Value
			} else {
				a.Previous.LoginFailed += r.Value
			}
			continue
		}
		local := at.In(w.loc)
		i, ok := index[local.Format(time.DateOnly)]
		if !ok {
			continue
		}
		if success {
			a.LoginSuccess += r.Value
			ov.LoginTrend[i].Success += r.Value
			ov.LoginByHour[local.Hour()].Success += r.Value
		} else {
			a.LoginFailed += r.Value
			ov.LoginTrend[i].Failed += r.Value
		}
	}
	a.TodayLogins = ov.LoginTrend[len(dates)-1].Success
	a.SuccessRate = rate(a.LoginSuccess, a.LoginFailed)
	a.Previous.SuccessRate = rate(a.Previous.LoginSuccess, a.Previous.LoginFailed)
	return nil
}

func rate(success, failed int64) float64 {
	if success+failed == 0 {
		return 0
	}
	return float64(success) / float64(success+failed)
}

// fillActiveUsers counts distinct active people over each window in one pass:
// the inner query reduces the log to one row per user, the outer one reads
// every window off that row.
func (s *Service) fillActiveUsers(ctx context.Context, tenantID int64, w window, a *AuthHealth) error {
	since := w.lastDays(30)
	if w.prevStart.Before(since) {
		since = w.prevStart
	}
	db := s.db.WithContext(ctx)
	perUser := db.Table("mxid_audit_log").
		Select(userKeyExpr+` AS user_key, MAX(created_at) AS last_seen,
			MAX(CASE WHEN created_at >= ? AND created_at < ? THEN 1 ELSE 0 END) AS in_previous`,
			w.prevStart, w.start).
		Where("tenant_id = ? AND event_type IN ? AND created_at >= ? AND created_at < ?",
			tenantID, userActivityEvents, since, w.end).
		Group("user_key")

	var out struct {
		DAU      int64 `gorm:"column:dau"`
		WAU      int64 `gorm:"column:wau"`
		MAU      int64 `gorm:"column:mau"`
		Current  int64 `gorm:"column:current_users"`
		Previous int64 `gorm:"column:previous_users"`
	}
	if err := db.Table("(?) AS per_user", perUser).
		Select(`COUNT(CASE WHEN last_seen >= ? THEN 1 END) AS dau,
			COUNT(CASE WHEN last_seen >= ? THEN 1 END) AS wau,
			COUNT(CASE WHEN last_seen >= ? THEN 1 END) AS mau,
			COUNT(CASE WHEN last_seen >= ? THEN 1 END) AS current_users,
			COUNT(CASE WHEN in_previous = 1 THEN 1 END) AS previous_users`,
			w.today, w.lastDays(7), w.lastDays(30), w.start).
		Where("user_key IS NOT NULL").Scan(&out).Error; err != nil {
		return err
	}
	a.DAU, a.WAU, a.MAU = out.DAU, out.WAU, out.MAU
	a.ActiveUsers, a.Previous.ActiveUsers = out.Current, out.Previous
	return nil
}

// fillDormant counts enabled accounts and apps with no activity in the last
// dormantDays days. One created within that period has not had the time to be
// dormant and is left out. Numbers only: who they are belongs on pages with their
// own permission.
func (s *Service) fillDormant(ctx context.Context, tenantID int64, w window, d *Dormant) error {
	db := s.db.WithContext(ctx)
	since := w.lastDays(dormantDays)
	d.Days = dormantDays

	if err := db.Table("mxid_user AS u").
		Where("u.tenant_id = ? AND u.status = ? AND u.deleted_at IS NULL AND u.created_at < ?", tenantID, statusActive, since).
		Where("NOT EXISTS (SELECT 1 FROM mxid_audit_log WHERE tenant_id = ? AND event_type IN ? AND created_at >= ? AND "+
			userKeyExpr+" = CAST(u.id AS TEXT))", tenantID, userActivityEvents, since).
		Count(&d.Users).Error; err != nil {
		return err
	}

	// SAML and CAS sign-ins started at the app leave no event, so for those
	// protocols "no record" is not "unused". They are counted, and reported
	// separately so nobody retires a live app on this figure alone.
	var apps struct {
		Total      int64 `gorm:"column:total"`
		Unobserved int64 `gorm:"column:unobserved"`
	}
	if err := db.Table("mxid_app AS a").
		Select("COUNT(*) AS total, COUNT(CASE WHEN a.protocol IN ('saml', 'cas') THEN 1 END) AS unobserved").
		Where("(a.tenant_id = ? OR a.tenant_id IS NULL) AND a.status = ? AND a.deleted_at IS NULL AND a.created_at < ?", tenantID, statusActive, since).
		Where("NOT EXISTS (SELECT 1 FROM mxid_audit_log WHERE tenant_id = ? AND event_type IN ? AND created_at >= ? AND "+
			appKeyExpr+" = CAST(a.id AS TEXT))", tenantID, appUsageEvents, since).
		Scan(&apps).Error; err != nil {
		return err
	}
	d.Apps, d.AppsUnobserved = apps.Total, apps.Unobserved
	return nil
}

func (s *Service) topApps(ctx context.Context, tenantID int64, w window) ([]AppUsage, error) {
	type row struct {
		AppKey   string `gorm:"column:app_key"`
		Launches int64  `gorm:"column:launches"`
		Issued   int64  `gorm:"column:issued"`
	}
	var rows []row
	err := s.db.WithContext(ctx).Table("mxid_audit_log").
		Select(appKeyExpr+` AS app_key,
			COUNT(CASE WHEN event_type = ? THEN 1 END) AS launches,
			COUNT(CASE WHEN event_type = ? THEN 1 END) AS issued`,
			event.AppLaunched, event.OIDCTokenIssued).
		Where("tenant_id = ? AND event_type IN ? AND created_at >= ? AND created_at < ?",
			tenantID, appUsageEvents, w.start, w.end).
		Where(appKeyExpr + " IS NOT NULL").
		Group("app_key").Order("COUNT(*) DESC, app_key").Limit(topAppsLimit).Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	out := make([]AppUsage, 0, len(rows))
	if len(rows) == 0 {
		return out, nil
	}
	ids := make([]int64, 0, len(rows))
	for _, r := range rows {
		if id, err := strconv.ParseInt(r.AppKey, 10, 64); err == nil {
			ids = append(ids, id)
		}
	}
	// Resolve app names in one query; fall back to the id for deleted apps.
	type nameRow struct {
		ID   int64  `gorm:"column:id"`
		Name string `gorm:"column:name"`
	}
	var names []nameRow
	// .Table() with an anonymous scan struct is invisible to the tenantscope
	// plugin, so the predicate is written out. It has to match
	// appdomain.App.TenantScopePredicate, NOT a plain equality: a globally
	// shared app has tenant_id NULL, and equality alone would drop those rows —
	// the chart would then show their launch counts against a blank name.
	if err := s.db.WithContext(ctx).Table("mxid_app").
		Select("id, name").
		Where("id IN ? AND (tenant_id = ? OR tenant_id IS NULL)", ids, tenantID).
		Scan(&names).Error; err != nil {
		return nil, err
	}
	nameByKey := make(map[string]string, len(names))
	for _, n := range names {
		nameByKey[itoa(n.ID)] = n.Name
	}
	for _, r := range rows {
		label := nameByKey[r.AppKey]
		if label == "" {
			label = "#" + r.AppKey
		}
		out = append(out, AppUsage{Name: label, Value: r.Launches + r.Issued, Launches: r.Launches, Issued: r.Issued})
	}
	return out, nil
}

// failureReasons maps the reasons the authn engine records to stable codes.
// Anything else becomes "other": a failed second factor records err.Error(),
// which can wrap an internal fault, and that text must not reach a response.
var failureReasons = map[string]string{
	"":                    "unknown",
	"invalid credentials": "invalid_credentials",
	"account locked":      "account_locked",
	"account disabled":    "account_disabled",
	"mfa required":        "mfa_required",
	"invalid totp code":   "mfa_invalid_code",
}

const (
	reasonOther         = "other"
	reasonCodeReused    = "mfa_code_reused"
	codeReusedRawPrefix = "mfa code already used"
)

func failureReason(raw string) string {
	if code, ok := failureReasons[raw]; ok {
		return code
	}
	if strings.HasPrefix(raw, codeReusedRawPrefix) {
		return reasonCodeReused
	}
	return reasonOther
}

// fillLoginFailures breaks failed logins down by reason and, when the caller
// may read the audit log, by account and source address. The account list is
// what people typed into the username box, which now and then is a password, so
// it needs the same permission as the log it comes from.
func (s *Service) fillLoginFailures(ctx context.Context, tenantID int64, w window, details bool, f *LoginFailures) error {
	top := func(expr string, limit int) ([]NameValue, error) {
		out := []NameValue{}
		err := s.db.WithContext(ctx).Table("mxid_audit_log").
			Select(expr+" AS name, count(*) AS value").
			Where("tenant_id = ? AND event_type = ? AND created_at >= ? AND created_at < ?",
				tenantID, event.LoginFailed, w.start, w.end).
			Where(expr + " <> ''").
			Group("name").Order("value DESC, name").Limit(limit).Scan(&out).Error
		return out, err
	}

	// Raw reasons are folded into codes before the cut to reasonsLimit; the
	// prefix keeps blanks past the filter shared with the other two lists.
	raw, err := top("'=' || COALESCE(detail->>'reason', '')", 100)
	if err != nil {
		return err
	}
	byCode := map[string]int64{}
	for _, r := range raw {
		byCode[failureReason(strings.TrimPrefix(r.Name, "="))] += r.Value
	}
	f.Reasons = make([]NameValue, 0, len(byCode))
	for code, n := range byCode {
		f.Reasons = append(f.Reasons, NameValue{Name: code, Value: n})
	}
	sort.Slice(f.Reasons, func(i, j int) bool {
		a, b := f.Reasons[i], f.Reasons[j]
		return a.Value > b.Value || a.Value == b.Value && a.Name < b.Name
	})
	f.Reasons = f.Reasons[:min(len(f.Reasons), reasonsLimit)]

	f.DetailsVisible = details
	f.Accounts, f.IPs = []NameValue{}, []NameValue{}
	if !details {
		return nil
	}
	if f.Accounts, err = top("actor_name", failuresLimit); err != nil {
		return err
	}
	f.IPs, err = top("ip", failuresLimit)
	return err
}
