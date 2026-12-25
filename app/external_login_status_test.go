package app

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/glebarez/sqlite"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
	"gorm.io/gorm"

	"github.com/imkerbos/mxid/internal/bootstrap"
	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/internal/domain/user"
	"github.com/imkerbos/mxid/pkg/ee/registry"
	"github.com/imkerbos/mxid/pkg/event"
	"github.com/imkerbos/mxid/pkg/session"
	"github.com/imkerbos/mxid/pkg/snowflake"
	"github.com/imkerbos/mxid/pkg/tenantscope"
)

const (
	extTenant = int64(42)
	extUser   = int64(7)
	extCode   = "123456"
)

// stubFactor accepts extCode as every user's TOTP code.
type stubFactor struct{}

func (stubFactor) HasVerifiedTOTP(context.Context, int64) (bool, error) { return true, nil }
func (stubFactor) VerifyTOTP(_ context.Context, _ int64, code string) error {
	if code != extCode {
		return errors.New("wrong code")
	}
	return nil
}
func (stubFactor) ConsumeBackupCode(context.Context, int64, string) error {
	return errors.New("wrong code")
}

// extLogin is the external sign-in seam over a real user service and engine.
type extLogin struct {
	db       *gorm.DB
	rdb      *redis.Client
	sessions *session.Manager
	module   *user.Module
	gate     externalLoginGate
	resolve  registry.ExternalLoginFunc
	// statusErr makes the account-status read fail.
	statusErr error
	failed    chan map[string]any
	ctx       context.Context
}

func newExtLogin(t *testing.T) *extLogin {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := db.AutoMigrate(&user.User{}, &user.UserDetail{}, &user.UserIdentity{}, &user.LoginRecord{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := db.Use(tenantscope.NewPlugin()); err != nil {
		t.Fatalf("tenant plugin: %v", err)
	}
	rdb := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	idGen, err := snowflake.New(1)
	if err != nil {
		t.Fatalf("snowflake: %v", err)
	}
	bus := event.NewBus(zap.NewNop())
	repo := user.NewGormRepository(db)

	x := &extLogin{
		db: db, rdb: rdb,
		sessions: session.NewManager(rdb, time.Hour, 24*time.Hour),
		module:   &user.Module{Repo: repo, Service: user.NewService(repo, idGen, bus, nil, nil, "")},
		failed:   make(chan map[string]any, 8),
	}
	bus.Subscribe(event.LoginFailed, func(_ context.Context, ev event.Event) {
		p, _ := ev.Payload.(map[string]any)
		x.failed <- p
	})
	users := authn.BuildUserQuerier(func(ctx context.Context, id int64) (*authn.UserInfo, error) {
		if x.statusErr != nil {
			return nil, x.statusErr
		}
		u, err := repo.GetByID(ctx, id)
		if err != nil {
			return nil, err
		}
		return &authn.UserInfo{ID: u.ID, Username: u.Username, Status: u.Status}, nil
	}, repo.UpdateLastLogin, repo.UpdateStatus)
	engine := authn.NewEngine(x.sessions, bus, idGen, &bootstrap.LoginConfig{}, users, rdb)
	engine.SetMFAVerifier(stubFactor{})
	engine.SetLoginRecorder(newUserLoginRecorderAdapter(x.module, zap.NewNop()))
	x.gate = externalLoginGate{engine: engine, logger: zap.NewNop()}
	x.resolve = newUserExternalResolver(x.module, x.gate).Resolve

	x.ctx = tenantscope.WithTenant(context.Background(), extTenant)
	return x
}

func (x *extLogin) seedUser(t *testing.T, status int, bound bool) {
	t.Helper()
	now := time.Now()
	email := "alice@example.com"
	if err := x.db.WithContext(x.ctx).Create(&user.User{
		ID: extUser, TenantID: extTenant, Username: "alice", Email: &email,
		PasswordHash: "x", Status: status, CreatedAt: now, UpdatedAt: now,
	}).Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if !bound {
		return
	}
	if err := x.db.WithContext(x.ctx).Create(&user.UserIdentity{
		ID: 8, UserID: extUser, TenantID: extTenant,
		ProviderType: "flowtest", ProviderID: "p1", ExternalID: "ext-1", CreatedAt: now, UpdatedAt: now,
	}).Error; err != nil {
		t.Fatalf("seed identity: %v", err)
	}
}

func (x *extLogin) setStatus(t *testing.T, status int) {
	t.Helper()
	if err := x.module.Repo.UpdateStatus(x.ctx, extUser, status); err != nil {
		t.Fatalf("set status: %v", err)
	}
}

func (x *extLogin) records(t *testing.T) []user.LoginRecord {
	t.Helper()
	var rows []user.LoginRecord
	if err := x.db.WithContext(x.ctx).Find(&rows).Error; err != nil {
		t.Fatalf("login records: %v", err)
	}
	return rows
}

// assertRefusalRecorded checks the refusal left what a refused password login
// leaves: a login record and a login.failed event, both with the reason.
func (x *extLogin) assertRefusalRecorded(t *testing.T, authType, stage, reason string) {
	t.Helper()
	rows := x.records(t)
	if len(rows) != 1 {
		t.Fatalf("login records = %d, want 1", len(rows))
	}
	r := rows[0]
	if r.Success || r.UserID == nil || *r.UserID != extUser || r.TenantID != extTenant ||
		r.AuthType != authType || r.Stage != stage || r.Reason == nil || *r.Reason != reason {
		t.Errorf("login record = %+v, want a failed %s/%s attempt with reason %q", r, authType, stage, reason)
	}
	select {
	case p := <-x.failed:
		if p["reason"] != reason || p["user_id"] != extUser {
			t.Errorf("login.failed payload = %v", p)
		}
	case <-time.After(5 * time.Second):
		t.Error("no login.failed event")
	}
}

var refusedStatuses = []struct {
	name   string
	status int
	reason string
}{
	{"locked", user.StatusLocked, "account locked"},
	{"disabled", user.StatusDisabled, "account disabled"},
	{"pending", user.StatusPending, "invalid credentials"},
}

// The portal and console callbacks share one resolver and differ in whether
// they allow account creation.
var extEntries = map[string]bool{"portal": true, "console": false}

func extInput(username string, autoCreate bool) *registry.ResolverInput {
	return &registry.ResolverInput{
		TenantID: extTenant, ProviderType: "flowtest", ProviderID: "p1", ExternalID: "ext-1",
		Username: username, AutoCreate: autoCreate,
	}
}

func TestExternalLogin_BoundAccountMustBeActive(t *testing.T) {
	for entry, autoCreate := range extEntries {
		for _, tc := range refusedStatuses {
			t.Run(entry+"/"+tc.name, func(t *testing.T) {
				x := newExtLogin(t)
				x.seedUser(t, tc.status, true)
				id, _, err := x.resolve(x.ctx, extInput("alice", autoCreate))
				if !errors.Is(err, errExternalLoginRefused) || id != 0 {
					t.Fatalf("resolve = (%d, %v), want a refusal", id, err)
				}
				x.assertRefusalRecorded(t, "flowtest", "login", tc.reason)
			})
		}
		t.Run(entry+"/active", func(t *testing.T) {
			x := newExtLogin(t)
			x.seedUser(t, user.StatusActive, true)
			id, name, err := x.resolve(x.ctx, extInput("alice", autoCreate))
			if err != nil || id != extUser || name != "alice" {
				t.Fatalf("resolve = (%d, %q, %v), want the bound account", id, name, err)
			}
			if n := len(x.records(t)); n != 0 {
				t.Errorf("an allowed sign-in recorded %d refusals", n)
			}
		})
	}
}

func TestExternalLogin_NewAccountSignsIn(t *testing.T) {
	x := newExtLogin(t)
	id, _, err := x.resolve(x.ctx, extInput("bob", true))
	if err != nil || id == 0 {
		t.Fatalf("resolve = (%d, %v), want a new account", id, err)
	}
}

// The refusal reaches the browser, so its text must be one sentence for every
// cause.
func TestExternalLogin_RefusalDoesNotSayWhy(t *testing.T) {
	for _, tc := range refusedStatuses {
		x := newExtLogin(t)
		x.seedUser(t, tc.status, true)
		if _, _, err := x.resolve(x.ctx, extInput("alice", true)); err == nil || err.Error() != "external sign-in refused" {
			t.Errorf("%s: error text = %v", tc.name, err)
		}
	}
	x := newExtLogin(t)
	x.seedUser(t, user.StatusActive, true)
	x.statusErr = errors.New("database detail")
	if _, _, err := x.resolve(x.ctx, extInput("alice", true)); err == nil || err.Error() != "external sign-in refused" {
		t.Errorf("unreadable status: error text = %v", err)
	}
}

func TestExternalLogin_UnreadableStatusIsRefused(t *testing.T) {
	x := newExtLogin(t)
	x.seedUser(t, user.StatusActive, true)
	x.statusErr = errors.New("database is down")
	if _, _, err := x.resolve(x.ctx, extInput("alice", true)); !errors.Is(err, errExternalLoginRefused) {
		t.Errorf("resolve: err = %v, want a refusal", err)
	}
	if err := x.gate.verifyTOTP(x.ctx, extUser, "192.0.2.10", extCode); !errors.Is(err, errExternalLoginRefused) {
		t.Errorf("parked step: err = %v, want a refusal", err)
	}
}

// An account can be disabled while the MFA challenge waits for its code.
func TestExternalLogin_ParkedStepRechecksStatus(t *testing.T) {
	for _, tc := range refusedStatuses {
		t.Run(tc.name, func(t *testing.T) {
			x := newExtLogin(t)
			x.seedUser(t, user.StatusActive, true)
			if _, _, err := x.resolve(x.ctx, extInput("alice", true)); err != nil {
				t.Fatalf("callback: %v", err)
			}
			x.setStatus(t, tc.status)
			if err := x.gate.verifyTOTP(x.ctx, extUser, "192.0.2.10", extCode); !errors.Is(err, errExternalLoginRefused) {
				t.Fatalf("err = %v, want a refusal", err)
			}
			x.assertRefusalRecorded(t, "external", "mfa", tc.reason)
		})
	}
}

// A wrong code answers as it always did, whatever the account's status: the
// status refusal is only for someone who proved they hold the account.
func TestExternalLogin_WrongCodeIsAnsweredBeforeStatus(t *testing.T) {
	for _, status := range []int{user.StatusActive, user.StatusLocked, user.StatusDisabled} {
		x := newExtLogin(t)
		x.seedUser(t, status, true)
		if err := x.gate.verifyTOTP(x.ctx, extUser, "192.0.2.10", "000000"); !errors.Is(err, authn.ErrMFAVerifyFailed) {
			t.Errorf("status %d: err = %v, want ErrMFAVerifyFailed", status, err)
		}
		if n := len(x.records(t)); n != 0 {
			t.Errorf("status %d: a wrong code recorded %d status refusals", status, n)
		}
	}
}

// An unbound identity matching an existing account is linked only after that
// account's code, and the code step refuses an account that may not sign in, so
// neither a session nor a binding follows.
func TestExternalLogin_LinkCandidateMustBeActive(t *testing.T) {
	for _, tc := range refusedStatuses {
		t.Run(tc.name, func(t *testing.T) {
			x := newExtLogin(t)
			x.seedUser(t, tc.status, false)
			_, _, err := x.resolve(x.ctx, extInput("alice", true))
			var link *registry.ExternalLinkRequired
			if !errors.As(err, &link) || link.UserID != extUser {
				t.Fatalf("resolve: err = %v, want a link offer for the account", err)
			}
			if err := x.gate.verifyTOTP(x.ctx, link.UserID, "192.0.2.10", extCode); !errors.Is(err, errExternalLoginRefused) {
				t.Fatalf("err = %v, want a refusal", err)
			}
		})
	}
	x := newExtLogin(t)
	x.seedUser(t, user.StatusActive, false)
	if err := x.gate.verifyTOTP(x.ctx, extUser, "192.0.2.10", extCode); err != nil {
		t.Errorf("active candidate refused: %v", err)
	}
}

// Run cannot be built in a unit test, so this reads the wiring: every seam that
// ends in an external session goes through the gate.
func TestExternalLogin_SeamsGoThroughTheGate(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "run.go", nil, 0)
	if err != nil {
		t.Fatalf("parse run.go: %v", err)
	}
	want := map[string]string{
		"ExternalLogin":    "externalGate",
		"VerifyStepUpTOTP": "externalGate.verifyTOTP",
		"Finish":           "externalGate.verifyPasskey",
	}
	ast.Inspect(f, func(n ast.Node) bool {
		kv, ok := n.(*ast.KeyValueExpr)
		if !ok {
			return true
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok || want[key.Name] == "" {
			return true
		}
		if sel, ok := kv.Value.(*ast.SelectorExpr); ok {
			switch x := sel.X.(type) {
			case *ast.Ident:
				if x.Name+"."+sel.Sel.Name == want[key.Name] {
					delete(want, key.Name)
				}
			case *ast.CallExpr:
				// newUserExternalResolver(userModule, externalGate).Resolve
				if arg, ok := x.Args[len(x.Args)-1].(*ast.Ident); ok && arg.Name == want[key.Name] {
					delete(want, key.Name)
				}
			}
		}
		return true
	})
	for key := range want {
		t.Errorf("InitContext.%s does not go through the account-status gate", key)
	}
}
