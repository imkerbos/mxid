package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"go.uber.org/zap"
	"gorm.io/gorm"

	"github.com/imkerbos/mxid/internal/domain/audit"
	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/internal/domain/user"
	"github.com/imkerbos/mxid/pkg/authz"
	"github.com/imkerbos/mxid/pkg/event"
	"github.com/imkerbos/mxid/pkg/session"
	"github.com/imkerbos/mxid/pkg/snowflake"
)

const statusAdmin = int64(1)

// onlyStatusAdmin gives statusAdmin every permission and everyone else none.
type onlyStatusAdmin struct{}

func (onlyStatusAdmin) EffectiveBindingsForUser(_ context.Context, _, userID int64) ([]authz.EffectiveBinding, error) {
	if userID != statusAdmin {
		return nil, nil
	}
	return []authz.EffectiveBinding{{
		RoleID: 1, Permissions: map[string]struct{}{"*": {}}, Source: "direct", ScopeType: authz.ScopeGlobal,
	}}, nil
}

// auditRows hands over each row the audit service would store.
type auditRows struct {
	audit.Repository
	rows chan *audit.AuditLog
}

func (r auditRows) Create(_ context.Context, log *audit.AuditLog) error {
	r.rows <- log
	return nil
}

// statusAPI serves the user routes over the real service, event bus, audit
// service and session revocation. The account under test has a session in every
// namespace.
type statusAPI struct {
	router   *gin.Engine
	bus      *event.Bus
	db       *gorm.DB
	sessions *session.Manager
	uid      int64
	audit    chan *audit.AuditLog
}

func newStatusAPI(t *testing.T, status int) *statusAPI {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&user.User{}); err != nil {
		t.Fatal(err)
	}
	idGen, err := snowflake.New(1)
	if err != nil {
		t.Fatal(err)
	}
	mgr, uid := revocationFixture(t)
	email, phone, name := "alice@example.com", "13800000000", "Alice"
	if err := db.Create(&user.User{
		ID: uid, TenantID: 1, Username: "alice", Email: &email, Phone: &phone, DisplayName: &name, PasswordHash: "x", Status: status,
	}).Error; err != nil {
		t.Fatal(err)
	}

	bus := event.NewBus(zap.NewNop())
	rows := make(chan *audit.AuditLog, 16)
	audit.NewService(auditRows{rows: rows}, idGen, bus, zap.NewNop(), 1).SubscribeEvents()
	subscribeStatusRevocation(bus, func(ctx context.Context, userID int64, why string) {
		revokeUserSessions(ctx, mgr, zap.NewNop(), userID, why)
	})

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set(authn.CtxUserID, statusAdmin)
		c.Set(authz.CtxAuthzKey, authz.NewService(onlyStatusAdmin{}, nil))
	})
	svc := user.NewService(user.NewGormRepository(db), idGen, bus, nil, nil, "")
	user.NewHandler(svc).RegisterRoutes(r.Group(""))
	return &statusAPI{router: r, bus: bus, db: db, sessions: mgr, uid: uid, audit: rows}
}

func (a *statusAPI) send(t *testing.T, method, path, body string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	a.router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
	}
}

// awaitAudit waits for a row of the given type that says the account's status
// became status.
func (a *statusAPI) awaitAudit(t *testing.T, typ string, status int) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case row := <-a.audit:
			var detail struct {
				Status int `json:"status"`
			}
			if err := json.Unmarshal(row.Detail, &detail); err != nil {
				t.Fatal(err)
			}
			if row.EventType == typ && detail.Status == status && row.ResourceID != nil && *row.ResourceID == a.uid {
				return
			}
		case <-deadline:
			t.Fatalf("no %s audit row says the status became %d", typ, status)
		}
	}
}

func (a *statusAPI) live(t *testing.T) int {
	t.Helper()
	n := 0
	for _, c := range liveSessions(t, a.sessions, a.uid) {
		n += c
	}
	return n
}

// What the two console forms send, byte for byte: the edit dialog of the user
// list and the basic-information form of the detail page.
const (
	listFormBody   = `{"display_name":"Alice","email":"alice@example.com","phone":"13800000000","status":%STATUS%}`
	detailFormBody = `{"display_name":"Alice","email":"alice@example.com","phone":"13800000000","avatar":"pic","status":%STATUS%}`
)

func withStatus(body, status string) string { return strings.ReplaceAll(body, "%STATUS%", status) }

// However an administrator takes an account out of service, the sessions it
// already holds end and the audit trail says what its status became.
func TestTakingAnAccountOutOfService_EndsSessionsAndIsAudited(t *testing.T) {
	const path = "/users/4242"
	for name, tc := range map[string]struct {
		method, path, body string
		status             int
		audited            string
	}{
		"status route, disable": {http.MethodPut, path + "/status", `{"status":3}`, user.StatusDisabled, event.UserUpdated},
		"status route, lock":    {http.MethodPut, path + "/status", `{"status":2}`, user.StatusLocked, event.UserLocked},
		"lock route":            {http.MethodPost, path + "/lock", `{"reason":"left"}`, user.StatusLocked, event.UserLocked},
		"batch disable":         {http.MethodPost, "/users/batch", `{"ids":["4242"],"action":"disable"}`, user.StatusDisabled, event.UserUpdated},
		"update, disable":       {http.MethodPut, path, `{"status":3}`, user.StatusDisabled, event.UserUpdated},
		"update, lock":          {http.MethodPut, path, `{"status":2}`, user.StatusLocked, event.UserLocked},
		"list form, disable":    {http.MethodPut, path, withStatus(listFormBody, "3"), user.StatusDisabled, event.UserUpdated},
		"list form, lock":       {http.MethodPut, path, withStatus(listFormBody, "2"), user.StatusLocked, event.UserLocked},
		"detail form, disable":  {http.MethodPut, path, withStatus(detailFormBody, "3"), user.StatusDisabled, event.UserUpdated},
		"detail form, lock":     {http.MethodPut, path, withStatus(detailFormBody, "2"), user.StatusLocked, event.UserLocked},
	} {
		t.Run(name, func(t *testing.T) {
			a := newStatusAPI(t, user.StatusActive)
			if n := a.live(t); n != 3 {
				t.Fatalf("%d sessions before, want one in each namespace", n)
			}

			a.send(t, tc.method, tc.path, tc.body)

			a.awaitAudit(t, tc.audited, tc.status)
			for deadline := time.Now().Add(5 * time.Second); a.live(t) > 0; time.Sleep(5 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("sessions left: %v", liveSessions(t, a.sessions, a.uid))
				}
			}
			var status int
			if err := a.db.Model(&user.User{}).Where("id = ?", a.uid).Pluck("status", &status).Error; err != nil || status != tc.status {
				t.Errorf("stored status %d (%v), want %d", status, err, tc.status)
			}
		})
	}
}

// Ending sessions here would sign people out for a rename, or let anyone sign
// somebody else out by getting their password wrong often enough.
func TestSessionsOutliveWhatIsNoStatusChange(t *testing.T) {
	for name, tc := range map[string]struct {
		from int
		do   func(*testing.T, *statusAPI)
	}{
		"form saved with the status it was opened with": {user.StatusActive, func(t *testing.T, a *statusAPI) {
			a.send(t, http.MethodPut, "/users/4242", withStatus(detailFormBody, "1"))
		}},
		"form saved for an account already disabled": {user.StatusDisabled, func(t *testing.T, a *statusAPI) {
			a.send(t, http.MethodPut, "/users/4242", withStatus(listFormBody, "3"))
		}},
		"form unlocks the account": {user.StatusLocked, func(t *testing.T, a *statusAPI) {
			a.send(t, http.MethodPut, "/users/4242", withStatus(listFormBody, "1"))
		}},
		"lockout by the login limiter": {user.StatusActive, func(_ *testing.T, a *statusAPI) {
			a.bus.Publish(context.Background(), event.Event{Type: event.UserLocked, Payload: map[string]any{
				"user_id": a.uid, "reason": "max_failed_attempts", "ip": "203.0.113.7",
			}})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			a := newStatusAPI(t, tc.from)
			tc.do(t, a)
			select {
			case <-a.audit:
			case <-time.After(5 * time.Second):
				t.Fatal("the event was not delivered")
			}
			// Handlers run on their own; nothing says when one has decided to do
			// nothing.
			time.Sleep(200 * time.Millisecond)
			if n := a.live(t); n != 3 {
				t.Errorf("%d of 3 sessions left", n)
			}
		})
	}
}
