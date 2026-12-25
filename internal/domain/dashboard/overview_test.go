package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"github.com/imkerbos/mxid/pkg/authz"
	"github.com/imkerbos/mxid/pkg/ee/license"
	"github.com/imkerbos/mxid/pkg/event"
)

const (
	tenantA = int64(1)
	tenantB = int64(2)
	// Past 2^53, so audit detail stores them as strings, as in production.
	bigUser = int64(360787997051850752)
	bigApp  = int64(360787997051850999)
)

var overviewDDL = []string{
	`CREATE {temp} TABLE mxid_audit_log (id BIGINT, tenant_id BIGINT, actor_id BIGINT, actor_name TEXT,
		event_type TEXT, resource_type TEXT, resource_id BIGINT, detail {json}, ip TEXT, geo_country TEXT, created_at {time})`,
	`CREATE {temp} TABLE mxid_user (id BIGINT, tenant_id BIGINT, status INTEGER, created_at {time}, deleted_at {time})`,
	`CREATE {temp} TABLE mxid_user_mfa (user_id BIGINT, type TEXT, verified BOOLEAN)`,
	`CREATE {temp} TABLE mxid_user_passkey (id BIGINT, tenant_id BIGINT, user_id BIGINT)`,
	`CREATE {temp} TABLE mxid_app (id BIGINT, tenant_id BIGINT, name TEXT, protocol TEXT, status INTEGER, created_at {time}, deleted_at {time})`,
	`CREATE {temp} TABLE mxid_organization (id BIGINT, tenant_id BIGINT, deleted_at {time})`,
	`CREATE {temp} TABLE mxid_user_group (id BIGINT, tenant_id BIGINT, deleted_at {time})`,
	`CREATE {temp} TABLE mxid_external_idp (id BIGINT, tenant_id BIGINT, deleted_at {time})`,
	`CREATE {temp} TABLE mxid_access_request (id BIGINT, tenant_id BIGINT, status TEXT)`,
	`CREATE {temp} TABLE mxid_offboarding_task (id BIGINT, tenant_id BIGINT, status INTEGER)`,
	`CREATE {temp} TABLE mxid_oidc_keyset (status INTEGER, expires_at {time})`,
	`CREATE {temp} TABLE mxid_app_cert (app_id BIGINT, cert_type TEXT, status INTEGER, expires_at {time})`,
}

// onEachDB runs fn on sqlite and, when MXID_E2E_DSN names a throwaway database,
// on Postgres too: the slot expression differs by dialect, and only Postgres
// has a session time zone. There the tables are session-temporary and the
// session zone is one no test uses.
func onEachDB(t *testing.T, fn func(t *testing.T, db *gorm.DB)) {
	t.Helper()
	run := func(name string, d gorm.Dialector, repl *strings.Replacer, setup ...string) {
		t.Run(name, func(t *testing.T) {
			db, err := gorm.Open(d, &gorm.Config{})
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			sqlDB, err := db.DB()
			if err != nil {
				t.Fatal(err)
			}
			sqlDB.SetMaxOpenConns(1) // in-memory and temp tables live on one connection
			t.Cleanup(func() { _ = sqlDB.Close() })
			for _, stmt := range append(setup, overviewDDL...) {
				mustExec(t, db, repl.Replace(stmt))
			}
			fn(t, db)
		})
	}
	run("sqlite", sqlite.Open(":memory:"), strings.NewReplacer("{temp}", "", "{json}", "TEXT", "{time}", "DATETIME"))
	if dsn := os.Getenv("MXID_E2E_DSN"); dsn != "" {
		run("postgres", postgres.Open(dsn), strings.NewReplacer("{temp}", "TEMP", "{json}", "JSONB", "{time}", "TIMESTAMPTZ"),
			`SET TIME ZONE 'Pacific/Auckland'`)
	}
}

func mustExec(t *testing.T, db *gorm.DB, sql string, args ...any) {
	t.Helper()
	if err := db.Exec(sql, args...).Error; err != nil {
		t.Fatalf("exec %.60q: %v", sql, err)
	}
}

type auditRow struct {
	tenant   int64 // 0 = tenantA
	event    string
	actor    int64
	name     string
	resource int64
	detail   string
	ip       string
	country  string
	at       string
}

func addAudit(t *testing.T, db *gorm.DB, rows ...auditRow) {
	t.Helper()
	null := func(v any) any {
		if reflect.ValueOf(v).IsZero() {
			return nil
		}
		return v
	}
	for _, r := range rows {
		if r.tenant == 0 {
			r.tenant = tenantA
		}
		if r.detail == "" {
			r.detail = "{}"
		}
		mustExec(t, db, `INSERT INTO mxid_audit_log (tenant_id, event_type, actor_id, actor_name, resource_id, detail, ip, geo_country, created_at)
			VALUES (?,?,?,?,?,?,?,?,?)`,
			r.tenant, r.event, null(r.actor), null(r.name), null(r.resource), r.detail, null(r.ip), null(r.country), mustTime(t, r.at))
	}
}

func overviewAt(t *testing.T, db *gorm.DB, now string, q Query) *Overview {
	t.Helper()
	s := NewService(db)
	s.now = func() time.Time { return mustTime(t, now) }
	ov, err := s.Overview(context.Background(), tenantA, q)
	if err != nil {
		t.Fatalf("Overview: %v", err)
	}
	return ov
}

func eq[T any](t *testing.T, what string, got, want T) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %+v, want %+v", what, got, want)
	}
}

const testNow = "2026-06-15T20:00:00Z"

// The "logins today" card and the last point of the trend showed different
// numbers: one counted from the process's midnight, the other grouped by the
// database session's day. Process, session and caller are in three different
// zones here, and only the caller's may matter.
func TestOverview_TodayMatchesTrendInCallersZone(t *testing.T) {
	prev := time.Local
	time.Local = mustLoc(t, "Asia/Shanghai")
	t.Cleanup(func() { time.Local = prev })

	onEachDB(t, func(t *testing.T, db *gorm.DB) {
		addAudit(t, db,
			auditRow{event: event.LoginSuccess, actor: 1, at: "2026-06-15T05:00:00Z"}, // yesterday 22:00 in LA
			auditRow{event: event.LoginSuccess, actor: 2, at: "2026-06-15T08:00:00Z"}, // today in LA, yesterday in Shanghai
			auditRow{event: event.LoginSuccess, actor: 3, at: "2026-06-15T17:00:00Z"}, // today in both
			auditRow{event: event.LoginFailed, at: "2026-06-15T09:00:00Z"},
		)
		ov := overviewAt(t, db, testNow, Query{RangeDays: 7, Location: mustLoc(t, "America/Los_Angeles")})

		last := ov.LoginTrend[len(ov.LoginTrend)-1]
		eq(t, "last trend point", last, TrendPoint{Date: "2026-06-15", Success: 2, Failed: 1})
		eq(t, "today_logins", ov.Auth.TodayLogins, last.Success)
		eq(t, "dau", ov.Auth.DAU, 2)
		eq(t, "yesterday", ov.LoginTrend[5], TrendPoint{Date: "2026-06-14", Success: 1})
		eq(t, "timezone", ov.Timezone, "America/Los_Angeles")
	})
}

// Active users counted sign-ins only, so everybody working inside an open
// session was missing.
func TestOverview_ActiveUsersIncludeAppUse(t *testing.T) {
	onEachDB(t, func(t *testing.T, db *gorm.DB) {
		at := "2026-06-15T10:00:00Z"
		addAudit(t, db,
			auditRow{event: event.LoginSuccess, actor: 1, at: at},
			auditRow{event: event.AppLaunched, actor: 1, resource: 9, at: at}, // same person
			auditRow{event: event.AppLaunched, actor: 2, resource: 9, at: at},
			auditRow{event: event.OIDCTokenIssued, actor: 3, resource: 9, detail: `{"user_id":"3"}`, at: at},
			// Written before issuance rows carried an actor: string and number ids.
			auditRow{event: event.OIDCTokenIssued, detail: `{"user_id":"360787997051850752"}`, at: at},
			auditRow{event: event.OIDCTokenIssued, actor: bigUser, at: at}, // the same user again
			auditRow{event: event.OIDCTokenIssued, detail: `{"user_id":4}`, at: at},
			// None of these is a person using the product now.
			auditRow{event: event.OIDCTokenIssued, detail: `{"client_id":"m2m"}`, at: at},
			auditRow{event: event.OIDCTokenRefreshed, detail: `{"user_id":"5"}`, at: at},
			auditRow{event: event.LoginFailed, actor: 6, at: at},
			auditRow{event: event.AppLaunched, actor: 7, tenant: tenantB, at: at},
			// Earlier in the week and month.
			auditRow{event: event.AppLaunched, actor: 8, at: "2026-06-09T00:00:00Z"},
			auditRow{event: event.AppLaunched, actor: 9, at: "2026-06-08T23:59:00Z"},
			auditRow{event: event.AppLaunched, actor: 10, at: "2026-05-17T00:00:00Z"},
			auditRow{event: event.AppLaunched, actor: 11, at: "2026-05-16T23:59:00Z"},
		)
		a := overviewAt(t, db, testNow, Query{RangeDays: 7}).Auth
		eq(t, "dau", a.DAU, 5)
		eq(t, "wau", a.WAU, 6)
		eq(t, "mau", a.MAU, 8)
		eq(t, "active_users", a.ActiveUsers, a.WAU)
		eq(t, "previous.active_users", a.Previous.ActiveUsers, 1)

		a = overviewAt(t, db, testNow, Query{RangeDays: 30}).Auth
		eq(t, "30d active_users", a.ActiveUsers, a.MAU)
		eq(t, "30d previous.active_users", a.Previous.ActiveUsers, 1)
	})
}

// Cards used a rolling now-7d while the trend drew seven civil days, so the
// chart did not add up to the figure above it.
func TestOverview_CardsAndTrendShareOneWindow(t *testing.T) {
	onEachDB(t, func(t *testing.T, db *gorm.DB) {
		for _, at := range []string{
			"2026-06-15T19:00:00Z", // today
			"2026-06-09T00:00:00Z", // first instant of the window
			"2026-06-08T23:00:00Z", // inside now-7d, outside seven civil days
		} {
			addAudit(t, db,
				auditRow{event: event.LoginSuccess, actor: 1, at: at, country: "SG", detail: `{"auth_type":"password"}`},
				auditRow{event: event.LoginFailed, at: at, detail: `{"reason":"account locked"}`},
				auditRow{event: event.LoginRisk, actor: 1, at: at},
				auditRow{event: event.AppLaunched, actor: 1, resource: 9, at: at},
			)
		}
		mustExec(t, db, `INSERT INTO mxid_user (id, tenant_id, status, created_at) VALUES (1,1,1,?),(2,1,1,?)`,
			mustTime(t, "2026-06-09T00:00:00Z"), mustTime(t, "2026-06-08T23:00:00Z"))

		ov := overviewAt(t, db, testNow, Query{RangeDays: 7})
		var success, failed int64
		for _, p := range ov.LoginTrend {
			success, failed = success+p.Success, failed+p.Failed
		}
		eq(t, "trend days", len(ov.LoginTrend), 7)
		eq(t, "first trend day", ov.LoginTrend[0].Date, "2026-06-09")
		eq(t, "trend success total", success, 2)
		eq(t, "login_success", ov.Auth.LoginSuccess, success)
		eq(t, "login_failed", ov.Auth.LoginFailed, failed)
		eq(t, "auth_methods", ov.AuthMethods, []NameValue{{"password", 2}})
		eq(t, "geo_top", ov.GeoTop, []NameValue{{"SG", 2}})
		eq(t, "failure reasons", ov.LoginFailures.Reasons, []NameValue{{"account_locked", 2}})
		eq(t, "risk_events", ov.Security.RiskEvents, 2)
		eq(t, "top app launches", ov.TopApps[0].Launches, 2)
		eq(t, "new_users", ov.Counts.NewUsers, 1)
	})
}

func TestOverview_PreviousPeriod(t *testing.T) {
	onEachDB(t, func(t *testing.T, db *gorm.DB) {
		// 6d20h of the window have elapsed, so the comparison starts 6d20h
		// before 2026-06-09T00:00Z.
		addAudit(t, db,
			auditRow{event: event.LoginSuccess, actor: 1, at: "2026-06-10T00:00:00Z"},
			auditRow{event: event.LoginSuccess, actor: 1, at: "2026-06-08T00:00:00Z"},
			auditRow{event: event.LoginSuccess, actor: 1, at: "2026-06-07T00:00:00Z"},
			auditRow{event: event.LoginSuccess, actor: 2, at: "2026-06-02T04:00:00Z"},
			auditRow{event: event.LoginFailed, at: "2026-06-08T00:00:00Z"},
			auditRow{event: event.LoginSuccess, actor: 3, at: "2026-06-02T03:59:00Z"}, // too early
			auditRow{event: event.LoginSuccess, actor: 4, tenant: tenantB, at: "2026-06-08T00:00:00Z"},
		)
		a := overviewAt(t, db, testNow, Query{RangeDays: 7}).Auth
		eq(t, "previous", a.Previous, AuthPrevious{LoginSuccess: 3, LoginFailed: 1, SuccessRate: 0.75, ActiveUsers: 2})
		eq(t, "login_success", a.LoginSuccess, 1)
	})
}

func TestOverview_LoginsByLocalHour(t *testing.T) {
	onEachDB(t, func(t *testing.T, db *gorm.DB) {
		addAudit(t, db,
			// Kathmandu is UTC+05:45, so an hour boundary falls at :15 UTC.
			auditRow{event: event.LoginSuccess, actor: 1, at: "2026-06-15T03:14:59Z"}, // 08:59
			auditRow{event: event.LoginSuccess, actor: 1, at: "2026-06-15T03:15:00Z"}, // 09:00
			auditRow{event: event.LoginSuccess, actor: 1, at: "2026-06-14T04:00:00Z"}, // 09:45
			auditRow{event: event.LoginFailed, at: "2026-06-15T03:15:00Z"},
			auditRow{event: event.LoginSuccess, actor: 1, tenant: tenantB, at: "2026-06-15T03:15:00Z"},
		)
		hours := overviewAt(t, db, testNow, Query{RangeDays: 7, Location: mustLoc(t, "Asia/Kathmandu")}).LoginByHour
		want := make([]HourPoint, 24)
		for h := range want {
			want[h].Hour = h
		}
		want[8].Success, want[9].Success = 1, 2
		eq(t, "login_by_hour", hours, want)
	})
}

func TestIsInternalIP(t *testing.T) {
	for ip, want := range map[string]bool{
		"10.0.0.1": true, "10.255.255.255": true, "172.16.0.1": true, "172.31.255.255": true, "192.168.1.1": true,
		"127.0.0.1": true, "127.8.8.8": true, "169.254.1.1": true, "100.64.0.1": true, "100.127.255.255": true,
		"::1": true, "fc00::1": true, "fdff::1": true, "fe80::1": true, "fe80::1%eth0": true, "febf::1": true,
		"::ffff:10.0.0.1": true, "::ffff:192.168.0.1": true, "::ffff:100.64.0.1": true, "::ffff:127.0.0.1": true,

		"8.8.8.8": false, "11.0.0.1": false, "172.15.255.255": false, "172.32.0.1": false, "192.169.0.1": false,
		"100.63.255.255": false, "100.128.0.1": false, "169.253.0.1": false, "2001:db8::1": false, "fec0::1": false,
		"::ffff:8.8.8.8": false,
		"":               false, "10.0.0": false, "10.0.0.256": false, "10.0.0.1:443": false, "not-an-ip": false, "10.evil.example": false,
	} {
		if got := isInternalIP(ip); got != want {
			t.Errorf("isInternalIP(%q) = %v, want %v", ip, got, want)
		}
	}
}

// On an internal-only deployment every sign-in was "unknown".
func TestOverview_GeoSeparatesInternalSources(t *testing.T) {
	onEachDB(t, func(t *testing.T, db *gorm.DB) {
		at := "2026-06-15T10:00:00Z"
		login := func(ip, country string) auditRow {
			return auditRow{event: event.LoginSuccess, actor: 1, ip: ip, country: country, at: at}
		}
		addAudit(t, db,
			login("10.1.2.3", ""), login("10.1.2.3", ""), login("::ffff:192.168.0.9", ""), login("fd00::1", ""),
			login("8.8.8.8", ""), login("", ""), login("garbage", ""),
			login("203.0.113.7", "SG"), login("10.9.9.9", "SG"), // a recorded country always wins
			auditRow{tenant: tenantB, event: event.LoginSuccess, actor: 1, ip: "10.1.2.3", at: at},
			auditRow{event: event.LoginFailed, ip: "10.1.2.3", at: at},
			auditRow{event: event.LoginSuccess, actor: 1, ip: "10.1.2.3", at: "2026-06-01T00:00:00Z"},
		)
		eq(t, "geo_top", overviewAt(t, db, testNow, Query{RangeDays: 7}).GeoTop,
			[]NameValue{{"private", 4}, {"unknown", 3}, {"SG", 2}})

		// Still at most eight entries with more countries than that.
		for _, c := range []string{"AA", "BB", "CC", "DD", "EE", "FF", "GG", "HH", "II"} {
			addAudit(t, db, login("203.0.113.7", c))
		}
		eq(t, "geo_top cap", len(overviewAt(t, db, testNow, Query{RangeDays: 7}).GeoTop), geoTopLimit)
	})
}

// Some events record who acted only as an id. It must survive as a string:
// a browser rounds a snowflake sent as a number.
func TestOverview_SecurityFeedCarriesActorID(t *testing.T) {
	onEachDB(t, func(t *testing.T, db *gorm.DB) {
		addAudit(t, db,
			auditRow{event: event.LoginRisk, actor: bigUser, at: "2026-06-15T10:00:00Z"},
			auditRow{event: event.UserLocked, at: "2026-06-15T09:00:00Z"},
		)
		recent := overviewAt(t, db, testNow, Query{RangeDays: 7}).Security.Recent
		for i := range recent {
			recent[i].Time = recent[i].Time.UTC() // Postgres returns the session zone
		}
		raw, err := json.Marshal(recent)
		if err != nil {
			t.Fatal(err)
		}
		eq(t, "recent", string(raw), `[{"time":"2026-06-15T10:00:00Z","event_type":"login.risk","actor":"","actor_id":"360787997051850752","ip":""},`+
			`{"time":"2026-06-15T09:00:00Z","event_type":"user.locked","actor":"","ip":""}]`)
	})
}

func TestOverview_LoginFailures(t *testing.T) {
	onEachDB(t, func(t *testing.T, db *gorm.DB) {
		at := "2026-06-15T10:00:00Z"
		fail := func(name, ip, detail string) auditRow {
			return auditRow{event: event.LoginFailed, name: name, ip: ip, detail: detail, at: at}
		}
		addAudit(t, db,
			fail("alice", "192.0.2.1", `{"reason":"invalid credentials"}`),
			fail("alice", "192.0.2.1", `{"reason":"invalid credentials"}`),
			fail("alice", "192.0.2.2", `{"reason":"invalid credentials"}`),
			fail("bob", "192.0.2.2", `{"reason":""}`),
			fail("bob", "", `{}`),
			fail("c", "192.0.2.3", `{"reason":"mfa code already used this window: totp code already used"}`),
			fail("d", "192.0.2.4", `{"reason":"get mfa: connection refused"}`),
			fail("e", "192.0.2.5", `{"reason":"invalid totp code"}`),
			fail("f", "192.0.2.6", `{"reason":"account locked"}`),
			fail("", "", `{"reason":"account disabled"}`),
			auditRow{tenant: tenantB, event: event.LoginFailed, name: "mallory", ip: "198.51.100.1", detail: `{"reason":"mfa required"}`, at: at},
		)
		got := overviewAt(t, db, testNow, Query{RangeDays: 7, FailureDetails: true}).LoginFailures
		eq(t, "failures", got, LoginFailures{
			Reasons: []NameValue{
				{"invalid_credentials", 3}, {"unknown", 2}, {"account_disabled", 1}, {"account_locked", 1},
				{"mfa_code_reused", 1}, {"mfa_invalid_code", 1}, {"other", 1},
			},
			Accounts:       []NameValue{{"alice", 3}, {"bob", 2}, {"c", 1}, {"d", 1}, {"e", 1}},
			IPs:            []NameValue{{"192.0.2.1", 2}, {"192.0.2.2", 2}, {"192.0.2.3", 1}, {"192.0.2.4", 1}, {"192.0.2.5", 1}},
			DetailsVisible: true,
		})

		// Without audit.read: reasons only.
		got = overviewAt(t, db, testNow, Query{RangeDays: 7}).LoginFailures
		eq(t, "accounts", got.Accounts, []NameValue{})
		eq(t, "ips", got.IPs, []NameValue{})
		eq(t, "details_visible", got.DetailsVisible, false)
		eq(t, "reasons", len(got.Reasons), 7)
	})
}

func TestOverview_TopAppsSplitsLaunchesAndTokens(t *testing.T) {
	onEachDB(t, func(t *testing.T, db *gorm.DB) {
		at := "2026-06-15T10:00:00Z"
		mustExec(t, db, `INSERT INTO mxid_app (id, tenant_id, name, protocol, status) VALUES
			(?,1,'wiki','oidc',1),(20,NULL,'shared','saml',1),(30,2,'foreign','oidc',1)`, bigApp)
		addAudit(t, db,
			auditRow{event: event.AppLaunched, resource: bigApp, at: at},
			auditRow{event: event.OIDCTokenIssued, resource: bigApp, at: at},
			auditRow{event: event.OIDCTokenIssued, detail: `{"app_id":"360787997051850999"}`, at: at}, // legacy row
			auditRow{event: event.OIDCTokenRefreshed, detail: `{"app_id":"360787997051850999"}`, at: at},
			auditRow{event: event.AppLaunched, resource: 20, at: at},
			auditRow{event: event.OIDCTokenIssued, detail: `{"client_id":"gone"}`, at: at}, // no app at all
			auditRow{event: event.AppLaunched, resource: 30, tenant: tenantB, at: at},
			auditRow{event: event.OIDCTokenIssued, resource: 30, at: at}, // name must not cross tenants
		)
		eq(t, "top_apps", overviewAt(t, db, testNow, Query{RangeDays: 7}).TopApps, []AppUsage{
			{Name: "wiki", Value: 3, Launches: 1, Issued: 2},
			{Name: "shared", Value: 1, Launches: 1},
			{Name: "#30", Value: 1, Issued: 1},
		})

		for i := int64(100); i < 120; i++ {
			addAudit(t, db, auditRow{event: event.AppLaunched, resource: i, at: at})
		}
		eq(t, "top_apps cap", len(overviewAt(t, db, testNow, Query{RangeDays: 7}).TopApps), topAppsLimit)
	})
}

func TestOverview_Dormant(t *testing.T) {
	onEachDB(t, func(t *testing.T, db *gorm.DB) {
		recent, old := "2026-05-17T00:00:00Z", "2026-05-16T23:59:00Z"
		gone := mustTime(t, old)
		mustExec(t, db, `INSERT INTO mxid_user (id, tenant_id, status, created_at, deleted_at) VALUES
			(1,1,1,?,NULL),(?,1,1,?,NULL),(3,1,1,?,NULL),(4,1,1,?,NULL),
			(5,1,3,?,NULL),(6,1,1,?,?),(7,2,1,?,NULL),
			(8,1,1,?,NULL),(9,1,1,?,NULL)`, // never used, but no older than the period
			gone, bigUser, gone, gone, gone, gone, gone, gone, gone, mustTime(t, recent), mustTime(t, testNow))
		mustExec(t, db, `INSERT INTO mxid_app (id, tenant_id, name, protocol, status, created_at, deleted_at) VALUES
			(10,1,'launched','oidc',1,?,NULL),(?,1,'legacy token','oidc',1,?,NULL),
			(12,1,'idle','oidc',1,?,NULL),(13,NULL,'idle shared','cas',1,?,NULL),(14,1,'idle','saml',1,?,NULL),
			(15,1,'disabled','oidc',2,?,NULL),(16,1,'deleted','oidc',1,?,?),(17,2,'foreign','oidc',1,?,NULL),
			(18,1,'new','oidc',1,?,NULL),(19,1,'new','saml',1,?,NULL),(20,NULL,'new shared','cas',1,?,NULL)`,
			gone, bigApp, gone, gone, gone, gone, gone, gone, gone, gone,
			mustTime(t, recent), mustTime(t, recent), mustTime(t, testNow))
		addAudit(t, db,
			auditRow{event: event.LoginSuccess, actor: 1, at: recent},
			auditRow{event: event.OIDCTokenIssued, detail: `{"user_id":"360787997051850752","app_id":"360787997051850999"}`, at: recent},
			auditRow{event: event.LoginSuccess, actor: 3, at: old},
			auditRow{event: event.LoginSuccess, actor: 4, tenant: tenantB, at: recent}, // another tenant's row wakes nobody
			auditRow{event: event.AppLaunched, resource: 10, actor: 1, at: recent},
			auditRow{event: event.AppLaunched, resource: 12, at: old},
		)
		// The selected range does not change the 30-day definition.
		for _, days := range []int{7, 30} {
			eq(t, "dormant", overviewAt(t, db, testNow, Query{RangeDays: days}).Dormant,
				Dormant{Days: 30, Users: 2, Apps: 3, AppsUnobserved: 2})
		}
	})
}

func TestOverview_MFAMethodsAndTodo(t *testing.T) {
	onEachDB(t, func(t *testing.T, db *gorm.DB) {
		now := mustTime(t, testNow)
		mustExec(t, db, `INSERT INTO mxid_user (id, tenant_id, status, created_at, deleted_at) VALUES
			(1,1,1,?,NULL),(2,1,1,?,NULL),(3,1,3,?,NULL),(4,1,1,?,?),(5,2,1,?,NULL)`, now, now, now, now, now, now)
		mustExec(t, db, `INSERT INTO mxid_user_mfa (user_id, type, verified) VALUES
			(1,'totp',true),(1,'sms',true),(2,'totp',true),(2,'email',false),(3,'totp',true),(4,'totp',true),(5,'totp',true)`)
		mustExec(t, db, `INSERT INTO mxid_access_request (id, tenant_id, status) VALUES (1,1,'pending'),(2,1,'approved'),(3,2,'pending')`)
		mustExec(t, db, `INSERT INTO mxid_offboarding_task (id, tenant_id, status) VALUES (1,1,0),(2,1,0),(3,1,1),(4,2,0)`)
		ov := overviewAt(t, db, testNow, Query{RangeDays: 7})
		eq(t, "mfa_methods", ov.MFAMethods, []NameValue{{"totp", 2}, {"sms", 1}})
		eq(t, "todo", ov.Todo, Todo{AccessRequests: 1, Offboardings: 2})
	})
}

// Passkeys live in a table of their own. Users are counted, not keys, and only
// those of this tenant who can sign in.
func TestOverview_MFAMethodsIncludePasskeys(t *testing.T) {
	onEachDB(t, func(t *testing.T, db *gorm.DB) {
		now := mustTime(t, testNow)
		mustExec(t, db, `INSERT INTO mxid_user (id, tenant_id, status, created_at, deleted_at) VALUES
			(1,1,1,?,NULL),(2,1,1,?,NULL),(3,1,3,?,NULL),(4,1,1,?,?),(5,2,1,?,NULL),(6,1,1,?,NULL)`, now, now, now, now, now, now, now)
		mustExec(t, db, `INSERT INTO mxid_user_mfa (user_id, type, verified) VALUES (1,'totp',true)`)
		mustExec(t, db, `INSERT INTO mxid_user_passkey (id, tenant_id, user_id) VALUES
			(1,1,1),(2,1,1),(3,1,2),
			(4,1,3),(5,1,4),(6,2,5),
			(7,2,6),(8,1,5)`) // the row and its user disagree on the tenant
		eq(t, "mfa_methods", overviewAt(t, db, testNow, Query{RangeDays: 7}).MFAMethods,
			[]NameValue{{"passkey", 2}, {"totp", 1}})
	})
}

func TestOverview_Health(t *testing.T) {
	t.Cleanup(func() { license.SetCurrent(nil) })
	license.SetCurrent(license.Load("not-a-license", time.Now()))

	onEachDB(t, func(t *testing.T, db *gorm.DB) {
		day := func(s string) time.Time { return mustTime(t, s+"T00:00:00Z") }
		mustExec(t, db, `INSERT INTO mxid_oidc_keyset (status, expires_at) VALUES (2,?),(1,?)`, day("2026-07-01"), day("2027-01-01"))
		mustExec(t, db, `INSERT INTO mxid_app (id, tenant_id, protocol, status, deleted_at) VALUES
			(1,1,'saml',1,NULL),(2,1,'saml',2,NULL),(3,1,'saml',1,?),(4,2,'saml',1,NULL),(5,1,'oidc',1,NULL)`, day("2026-01-01"))
		early := day("2026-06-20")
		mustExec(t, db, `INSERT INTO mxid_app_cert (app_id, cert_type, status, expires_at) VALUES
			(1,'signing',1,?),(1,'signing',1,?),(1,'signing',2,?),(1,'encryption',1,?),(1,'signing',1,NULL),
			(2,'signing',1,?),(3,'signing',1,?),(4,'signing',1,?),(5,'signing',1,?)`,
			day("2026-12-01"), day("2026-09-01"), early, early, early, early, early, early)

		h := overviewAt(t, db, testNow, Query{RangeDays: 7}).Health
		eq(t, "license_state", h.LicenseState, "invalid")
		if h.OIDCKeyExpiresAt == nil || !h.OIDCKeyExpiresAt.Equal(day("2027-01-01")) {
			t.Errorf("oidc_key_expires_at = %v, want the active key's expiry", h.OIDCKeyExpiresAt)
		}
		if h.SAMLCertExpiresAt == nil || !h.SAMLCertExpiresAt.Equal(day("2026-09-01")) {
			t.Errorf("saml_cert_expires_at = %v, want the soonest live SAML signing certificate", h.SAMLCertExpiresAt)
		}
		if h.LicenseExpiresAt != nil || h.MailEnabled != nil {
			t.Errorf("unknown values must be absent, got %+v", h)
		}

		s := NewService(db)
		var mailErr error
		s.SetMailEnabledCheck(func(_ context.Context, tenantID int64) (bool, error) { return tenantID == tenantA, mailErr })
		h = Health{}
		if err := s.fillHealth(context.Background(), tenantA, &h); err != nil || h.MailEnabled == nil || !*h.MailEnabled {
			t.Errorf("mail_enabled = %v (err %v), want true", h.MailEnabled, err)
		}
		mailErr = context.DeadlineExceeded
		h = Health{}
		if err := s.fillHealth(context.Background(), tenantA, &h); err != nil || h.MailEnabled != nil {
			t.Errorf("unreadable mail setting: got %v (err %v), want unknown and no failure", h.MailEnabled, err)
		}
	})
}

// A new installation has no rows at all: every list must encode as [] and every
// figure as 0, never null or NaN.
func TestOverview_EmptyDatabase(t *testing.T) {
	onEachDB(t, func(t *testing.T, db *gorm.DB) {
		ov := overviewAt(t, db, testNow, Query{RangeDays: 30, FailureDetails: true})
		eq(t, "trend days", len(ov.LoginTrend), 30)
		eq(t, "hours", len(ov.LoginByHour), 24)
		eq(t, "auth", ov.Auth, AuthHealth{})
		eq(t, "dormant", ov.Dormant, Dormant{Days: 30})
		eq(t, "todo", ov.Todo, Todo{})
		raw, err := json.Marshal(ov)
		if err != nil {
			t.Fatal(err)
		}
		for _, list := range []string{"auth_methods", "top_apps", "geo_top", "reasons", "accounts", "ips", "mfa_methods", "recent", "apps_by_protocol"} {
			if !strings.Contains(string(raw), `"`+list+`":[]`) {
				t.Errorf("%s does not encode as [] in %s", list, raw)
			}
		}
	})
}

// The route needs only user.read, so what the audit log says about failed
// logins is added only for callers who could read that log.
func TestHandlerOverview_Parameters(t *testing.T) {
	onEachDB(t, func(t *testing.T, db *gorm.DB) {
		svc := NewService(db)
		addAudit(t, db, auditRow{event: event.LoginFailed, name: "alice", ip: "192.0.2.1", at: time.Now().UTC().Format(time.RFC3339)})
		get := func(query string, perms ...string) (int, Overview) {
			gin.SetMode(gin.TestMode)
			r := gin.New()
			r.Use(func(c *gin.Context) {
				c.Set("user_id", int64(42))
				c.Set("tenant_id", tenantA)
				c.Set(authz.CtxAuthzKey, authz.NewService(stubBindings{perms: perms}, stubOrgTree{}))
			})
			NewHandler(svc, tenantA).RegisterRoutes(&r.RouterGroup)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/dashboard/overview"+query, nil))
			var body struct {
				Data Overview `json:"data"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode: %v", err)
			}
			return w.Code, body.Data
		}

		if code, _ := get("", "audit.read"); code != http.StatusForbidden {
			t.Errorf("without user.read: status %d, want 403", code)
		}
		_, ov := get("", "user.read")
		if ov.LoginFailures.DetailsVisible || len(ov.LoginFailures.Accounts)+len(ov.LoginFailures.IPs) != 0 {
			t.Errorf("failure details shown without audit.read: %+v", ov.LoginFailures)
		}
		_, ov = get("", "user.read", "audit.read")
		eq(t, "accounts with audit.read", ov.LoginFailures.Accounts, []NameValue{{"alice", 1}})

		for query, want := range map[string]int{"": 7, "?range=30": 30, "?range=7": 7, "?range=90": 7, "?range=-1": 7, "?range=x": 7} {
			if _, ov := get(query, "user.read"); ov.RangeDays != want {
				t.Errorf("%q: range_days = %d, want %d", query, ov.RangeDays, want)
			}
		}
		for query, want := range map[string]string{"": "UTC", "?tz=Asia/Shanghai": "Asia/Shanghai", "?tz=Bogus": "UTC"} {
			if _, ov := get(query, "user.read"); ov.Timezone != want {
				t.Errorf("%q: timezone = %q, want %q", query, ov.Timezone, want)
			}
		}
	})
}

// bindingsByTenant holds the permissions a caller has in each tenant.
type bindingsByTenant struct {
	perms map[int64]string
	err   error
}

func (b bindingsByTenant) EffectiveBindingsForUser(_ context.Context, tenantID, _ int64) ([]authz.EffectiveBinding, error) {
	perm := map[string]struct{}{b.perms[tenantID]: {}}
	return []authz.EffectiveBinding{{Permissions: perm, ScopeType: authz.ScopeGlobal}}, b.err
}

// Who may see failed-login details is decided in the tenant the session belongs
// to, not in the one being looked at, and an unanswered check means no.
func TestHandlerOverview_FailureDetailsPermission(t *testing.T) {
	const session, override, fallback = tenantB, tenantA, int64(99)
	for name, tc := range map[string]struct {
		bindings bindingsByTenant
		query    string
		noTenant bool
		want     bool
	}{
		"held in the session tenant":            {bindingsByTenant{perms: map[int64]string{session: "audit.read"}}, "", false, true},
		"held in the override tenant only":      {bindingsByTenant{perms: map[int64]string{override: "audit.read"}}, "", false, false},
		"held in the default tenant only":       {bindingsByTenant{perms: map[int64]string{fallback: "audit.read"}}, "", false, false},
		"drilldown by super_admin":              {bindingsByTenant{perms: map[int64]string{session: "*"}}, "?tenant_id=77", false, true},
		"no session tenant, held in the tenant": {bindingsByTenant{perms: map[int64]string{override: "audit.read"}}, "", true, true},
		"check fails":                           {bindingsByTenant{perms: map[int64]string{session: "audit.read"}, err: errors.New("db down")}, "", false, false},
	} {
		t.Run(name, func(t *testing.T) {
			onEachDB(t, func(t *testing.T, db *gorm.DB) {
				at := time.Now().UTC().Format(time.RFC3339)
				addAudit(t, db,
					auditRow{tenant: override, event: event.LoginFailed, name: "alice", ip: "192.0.2.1", at: at},
					auditRow{tenant: 77, event: event.LoginFailed, name: "alice", ip: "192.0.2.1", at: at})
				gin.SetMode(gin.TestMode)
				r := gin.New()
				// Mounted without the route's own check, which would answer first.
				r.GET("/overview", func(c *gin.Context) {
					c.Set("user_id", int64(42))
					c.Set("tenant_id", override)
					if !tc.noTenant {
						c.Set("session_tenant_id", session)
					}
					c.Set(authz.CtxAuthzKey, authz.NewService(tc.bindings, stubOrgTree{}))
				}, NewHandler(NewService(db), fallback).Overview)
				w := httptest.NewRecorder()
				r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/overview"+tc.query, nil))
				var body struct {
					Data Overview `json:"data"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusOK {
					t.Fatalf("status %d, decode: %v", w.Code, err)
				}
				f := body.Data.LoginFailures
				eq(t, "details_visible", f.DetailsVisible, tc.want)
				eq(t, "accounts shown", len(f.Accounts) != 0, tc.want)
				eq(t, "addresses shown", len(f.IPs) != 0, tc.want)
				eq(t, "reasons", len(f.Reasons), 1)
			})
		})
	}
}
