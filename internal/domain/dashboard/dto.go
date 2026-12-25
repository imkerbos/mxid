package dashboard

import "time"

// Overview is the single aggregated payload the console dashboard renders.
// One round-trip drives every card / chart / panel so the page paints in a
// single request instead of fanning out to a dozen count endpoints.
type Overview struct {
	Counts      Counts        `json:"counts"`
	Auth        AuthHealth    `json:"auth"`
	LoginTrend  []TrendPoint  `json:"login_trend"`
	AuthMethods []NameValue   `json:"auth_methods"`
	TopApps     []AppUsage    `json:"top_apps"`
	GeoTop      []NameValue   `json:"geo_top"`
	Security    SecurityPanel `json:"security"`
	// LoginByHour counts successful logins by local hour of day over the range;
	// always 24 entries.
	LoginByHour   []HourPoint   `json:"login_by_hour"`
	LoginFailures LoginFailures `json:"login_failures"`
	MFAMethods    []NameValue   `json:"mfa_methods"` // active users by verified factor, passkeys included
	Dormant       Dormant       `json:"dormant"`
	Todo          Todo          `json:"todo"`
	Health        Health        `json:"health"`
	RangeDays     int           `json:"range_days"`
	// Timezone is the zone the days were counted in: the one requested, or UTC
	// when that was missing or unknown.
	Timezone    string    `json:"timezone"`
	GeneratedAt time.Time `json:"generated_at"`
}

// Counts are point-in-time inventory metrics (not range-bound).
type Counts struct {
	Users           int64       `json:"users"`
	UsersActive     int64       `json:"users_active"`
	Apps            int64       `json:"apps"`
	AppsByProtocol  []NameValue `json:"apps_by_protocol"`
	Orgs            int64       `json:"orgs"`
	Groups          int64       `json:"groups"`
	IdentitySources int64       `json:"identity_sources"`
	ActiveSessions  int64       `json:"active_sessions"`
	MFAEnrolled     int64       `json:"mfa_enrolled"`
	MFACoverage     float64     `json:"mfa_coverage"` // 0..1, mfa_enrolled / active users
	NewUsers        int64       `json:"new_users"`    // created within range
}

// AuthHealth covers authentication volume + quality over the selected range,
// plus the DAU / WAU / MAU active-user windows (1, 7 and 30 civil days, today
// included). An active user is one with an event in userActivityEvents.
type AuthHealth struct {
	TodayLogins  int64   `json:"today_logins"`
	LoginSuccess int64   `json:"login_success"` // over range
	LoginFailed  int64   `json:"login_failed"`  // over range
	SuccessRate  float64 `json:"success_rate"`  // 0..1
	DAU          int64   `json:"dau"`
	WAU          int64   `json:"wau"`
	MAU          int64   `json:"mau"`
	ActiveUsers  int64   `json:"active_users"` // over range
	// Previous holds the same figures for the equally long period immediately
	// before the range; see window.prevStart.
	Previous AuthPrevious `json:"previous"`
}

// AuthPrevious is the comparison period for the range-bound auth figures.
type AuthPrevious struct {
	LoginSuccess int64   `json:"login_success"`
	LoginFailed  int64   `json:"login_failed"`
	SuccessRate  float64 `json:"success_rate"` // 0..1
	ActiveUsers  int64   `json:"active_users"`
}

// HourPoint is one local hour of the day, 0..23.
type HourPoint struct {
	Hour    int   `json:"hour"`
	Success int64 `json:"success"`
}

// AppUsage is one app's use over the range. Value = Launches + Issued; opening
// an OIDC app from the portal contributes to both.
type AppUsage struct {
	Name     string `json:"name"`
	Value    int64  `json:"value"`
	Launches int64  `json:"launches"` // opened from the portal
	Issued   int64  `json:"issued"`   // OIDC tokens issued
}

// LoginFailures breaks failed logins down over the range.
type LoginFailures struct {
	Reasons []NameValue `json:"reasons"` // stable codes, see failureReason
	// Accounts and IPs are empty when DetailsVisible is false, i.e. the caller
	// may not read the audit log.
	Accounts       []NameValue `json:"accounts"`
	IPs            []NameValue `json:"ips"`
	DetailsVisible bool        `json:"details_visible"`
}

// Dormant counts enabled accounts and apps created more than Days days ago and
// without activity in that period.
type Dormant struct {
	Days  int   `json:"days"`
	Users int64 `json:"users"`
	Apps  int64 `json:"apps"`
	// AppsUnobserved is the part of Apps that uses SAML or CAS, whose sign-ins
	// started at the app are not recorded: these may well be in use.
	AppsUnobserved int64 `json:"apps_unobserved"`
}

// Todo counts items waiting for an administrator.
type Todo struct {
	AccessRequests int64 `json:"access_requests"` // awaiting approval
	Offboardings   int64 `json:"offboardings"`    // with unreviewed items
}

// Health reports states and dates only, never the material behind them. A nil
// field means unknown or not applicable.
type Health struct {
	LicenseState      string     `json:"license_state"` // ce | ee | expired | invalid | mismatch
	LicenseExpiresAt  *time.Time `json:"license_expires_at"`
	OIDCKeyExpiresAt  *time.Time `json:"oidc_key_expires_at"`
	SAMLCertExpiresAt *time.Time `json:"saml_cert_expires_at"` // soonest among enabled SAML apps
	MailEnabled       *bool      `json:"mail_enabled"`
}

// TrendPoint is one day in the login trend line. Days with no activity are
// emitted as zero so the chart line stays continuous.
type TrendPoint struct {
	Date    string `json:"date"` // YYYY-MM-DD
	Success int64  `json:"success"`
	Failed  int64  `json:"failed"`
}

// NameValue is a generic label/count pair for donut + bar charts.
type NameValue struct {
	Name  string `json:"name" gorm:"column:name"`
	Value int64  `json:"value" gorm:"column:value"`
}

// SecurityPanel summarizes security-relevant events over the range plus a
// recent feed for the activity list.
type SecurityPanel struct {
	RiskEvents       int64           `json:"risk_events"`
	LockedUsers      int64           `json:"locked_users"`
	TokenReuse       int64           `json:"token_reuse"`
	SuperAdminGrants int64           `json:"super_admin_grants"`
	PIIViews         int64           `json:"pii_views"`
	Recent           []SecurityEvent `json:"recent"`
}

// SecurityEvent is one row in the security feed.
type SecurityEvent struct {
	Time      time.Time `json:"time"`
	EventType string    `json:"event_type"`
	Actor     string    `json:"actor"`
	// ActorID identifies the actor when no name was recorded.
	ActorID *int64 `json:"actor_id,string,omitempty"`
	IP      string `json:"ip"`
}
