package passkey

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/glebarez/sqlite"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"

	"github.com/imkerbos/mxid/pkg/session"
	"github.com/imkerbos/mxid/pkg/tenantscope"
)

const (
	testRPID         = "id.example.com"
	testPortalURL    = "https://id.example.com"
	testPortalOrigin = "https://id.example.com"
	testConsoleURL   = "https://id.example.com/console"
	testOtherRPID    = "evil.example.net"
	testOtherOrigin  = "https://evil.example.net"
	testTenant       = int64(1)
	userA            = int64(1001)
	userB            = int64(1002)
	nsPortal         = session.NamespacePortal
	nsConsole        = session.NamespaceConsole
	bindA            = "register:session-a"
	bindB            = "register:session-b"
	loginBind        = "mfa:challenge-a"
)

type fixture struct {
	t       *testing.T
	svc     *Service
	repo    Repository
	db      *gorm.DB
	rdb     *redis.Client
	mr      *miniredis.Miniredis
	ctx     context.Context
	urls    *testURLs
	removed []int64
}

type testURLs struct {
	portal, console, override atomic.Value
}

func (u *testURLs) src() RPSource {
	return RPSource{
		PortalURL:  func(context.Context) string { return u.portal.Load().(string) },
		ConsoleURL: func(context.Context) string { return u.console.Load().(string) },
		Override:   func(context.Context) string { return u.override.Load().(string) },
	}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureDSN(t, ":memory:")
}

// newFixtureDSN builds the fixture on the given SQLite DSN; the concurrency
// tests use a file database so several connections really run at once.
func newFixtureDSN(t *testing.T, dsn string) *fixture {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Use(tenantscope.NewPlugin()); err != nil {
		t.Fatal(err)
	}
	if err := db.WithContext(tenantscope.SystemContext()).AutoMigrate(&Passkey{}, &UserHandle{}); err != nil {
		t.Fatal(err)
	}
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	u := &testURLs{}
	u.portal.Store(testPortalURL)
	u.console.Store(testConsoleURL)
	u.override.Store("")

	f := &fixture{t: t, db: db, rdb: rdb, mr: mr, urls: u, ctx: tenantscope.WithTenant(context.Background(), testTenant)}
	var next int64 = 5000
	f.repo = NewGormRepository(db)
	f.svc = NewService(Deps{
		Repo:  f.repo,
		Redis: rdb,
		IDGen: func() int64 { return atomic.AddInt64(&next, 1) },
		RP:    u.src(),
		User: func(_ context.Context, id int64) (string, string, error) {
			return "user" + string(rune('0'+id%10)), "User", nil
		},
		AfterLastRemoved: func(_ context.Context, id int64) error {
			f.removed = append(f.removed, id)
			return nil
		},
	})
	return f
}

// register runs a full registration for user with a fresh authenticator.
func (f *fixture) register(user int64, binding string) (*vAuthenticator, *View) {
	f.t.Helper()
	a := newVAuthenticator(f.t, testRPID, testPortalOrigin)
	b, err := f.svc.BeginRegistration(f.ctx, nsPortal, user, binding)
	if err != nil {
		f.t.Fatalf("begin registration: %v", err)
	}
	v, err := f.svc.FinishRegistration(f.ctx, nsPortal, user, binding, b.Ceremony, "", a.create(b.Options))
	if err != nil {
		f.t.Fatalf("finish registration: %v", err)
	}
	return a, v
}

func (f *fixture) beginLogin(user int64) *Begin {
	f.t.Helper()
	b, err := f.svc.BeginLogin(f.ctx, nsPortal, user, loginBind)
	if err != nil {
		f.t.Fatalf("begin login: %v", err)
	}
	return b
}

func TestRegisterThenAuthenticate(t *testing.T) {
	f := newFixture(t)
	b, err := f.svc.BeginRegistration(f.ctx, nsPortal, userA, bindA)
	if err != nil {
		t.Fatal(err)
	}
	o := decodeOpts[creationOpts](t, b.Options)
	if o.PublicKey.RP.ID != testRPID {
		t.Fatalf("rp.id = %q, want %q", o.PublicKey.RP.ID, testRPID)
	}
	if o.PublicKey.AuthenticatorSelection.ResidentKey != "preferred" ||
		o.PublicKey.AuthenticatorSelection.UserVerification != "preferred" {
		t.Fatalf("authenticatorSelection = %+v", o.PublicKey.AuthenticatorSelection)
	}
	if o.PublicKey.Attestation != "none" {
		t.Fatalf("attestation = %q", o.PublicKey.Attestation)
	}
	if n := len(unb64(t, o.PublicKey.User.ID)); n != userHandleBytes {
		t.Fatalf("user handle is %d bytes, want an opaque %d", n, userHandleBytes)
	}

	a := newVAuthenticator(t, testRPID, testPortalOrigin)
	v, err := f.svc.FinishRegistration(f.ctx, nsPortal, userA, bindA, b.Ceremony, "  Laptop  ", a.create(b.Options))
	if err != nil {
		t.Fatalf("finish registration: %v", err)
	}
	if v.Name != "Laptop" {
		t.Fatalf("view = %+v", v)
	}
	if strings.Join(v.Transports, ",") != "hybrid,internal" && strings.Join(v.Transports, ",") != "internal,hybrid" {
		t.Fatalf("transports = %v, want unknown ones dropped", v.Transports)
	}
	raw, _ := json.Marshal(v)
	if strings.Contains(string(raw), "public_key") || strings.Contains(string(raw), "credential_id") {
		t.Fatalf("view leaks key material: %s", raw)
	}

	// A second registration excludes the first credential and reuses the handle.
	b2, err := f.svc.BeginRegistration(f.ctx, nsPortal, userA, bindA)
	if err != nil {
		t.Fatal(err)
	}
	o2 := decodeOpts[creationOpts](t, b2.Options)
	if len(o2.PublicKey.ExcludeCredentials) != 1 || o2.PublicKey.User.ID != o.PublicKey.User.ID {
		t.Fatalf("second begin: exclude=%d handle same=%v", len(o2.PublicKey.ExcludeCredentials), o2.PublicKey.User.ID == o.PublicKey.User.ID)
	}

	a.count = 1
	lb := f.beginLogin(userA)
	if err := f.svc.FinishLogin(f.ctx, nsPortal, userA, loginBind, lb.Ceremony, a.get(lb.Options)); err != nil {
		t.Fatalf("finish login: %v", err)
	}
	rows, _ := f.repo.ListByUser(f.ctx, userA)
	if rows[0].SignCount != 1 || rows[0].LastUsedAt == nil || !rows[0].UserVerified {
		t.Fatalf("use not recorded: count=%d last=%v uv=%v", rows[0].SignCount, rows[0].LastUsedAt, rows[0].UserVerified)
	}
}

func TestCeremonyReplayRefused(t *testing.T) {
	f := newFixture(t)
	a, _ := f.register(userA, bindA)
	a.count = 1
	lb := f.beginLogin(userA)
	resp := a.get(lb.Options)
	if err := f.svc.FinishLogin(f.ctx, nsPortal, userA, loginBind, lb.Ceremony, resp); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.FinishLogin(f.ctx, nsPortal, userA, loginBind, lb.Ceremony, resp); !errors.Is(err, ErrCeremonyInvalid) {
		t.Fatalf("replay: err = %v, want ErrCeremonyInvalid", err)
	}
}

func TestCeremonySpentByFailedFinish(t *testing.T) {
	f := newFixture(t)
	a, _ := f.register(userA, bindA)
	lb := f.beginLogin(userA)
	a.origin = testOtherOrigin
	if err := f.svc.FinishLogin(f.ctx, nsPortal, userA, loginBind, lb.Ceremony, a.get(lb.Options)); !errors.Is(err, ErrVerifyFailed) {
		t.Fatalf("bad origin: %v", err)
	}
	a.origin = testPortalOrigin
	a.count = 1
	if err := f.svc.FinishLogin(f.ctx, nsPortal, userA, loginBind, lb.Ceremony, a.get(lb.Options)); !errors.Is(err, ErrCeremonyInvalid) {
		t.Fatalf("retry after failure: %v, want ErrCeremonyInvalid", err)
	}
}

func TestCeremonyExpiredRefused(t *testing.T) {
	f := newFixture(t)
	a, _ := f.register(userA, bindA)
	a.count = 1
	lb := f.beginLogin(userA)
	f.mr.FastForward(CeremonyTTL + time.Second)
	if err := f.svc.FinishLogin(f.ctx, nsPortal, userA, loginBind, lb.Ceremony, a.get(lb.Options)); !errors.Is(err, ErrCeremonyInvalid) {
		t.Fatalf("expired: %v", err)
	}
}

func TestCeremonyBoundToUserAndBinding(t *testing.T) {
	f := newFixture(t)
	// Registration begun by A cannot be finished as B.
	a := newVAuthenticator(t, testRPID, testPortalOrigin)
	b, err := f.svc.BeginRegistration(f.ctx, nsPortal, userA, bindA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.FinishRegistration(f.ctx, nsPortal, userB, bindA, b.Ceremony, "", a.create(b.Options)); !errors.Is(err, ErrCeremonyInvalid) {
		t.Fatalf("other user: %v", err)
	}
	// Nor from another session, another namespace, or as a login.
	for name, finish := range map[string]func(tok string, body []byte) error{
		"binding": func(tok string, body []byte) error {
			_, err := f.svc.FinishRegistration(f.ctx, nsPortal, userA, bindB, tok, "", body)
			return err
		},
		"namespace": func(tok string, body []byte) error {
			_, err := f.svc.FinishRegistration(f.ctx, nsConsole, userA, bindA, tok, "", body)
			return err
		},
		"kind": func(tok string, body []byte) error {
			return f.svc.FinishLogin(f.ctx, nsPortal, userA, bindA, tok, body)
		},
	} {
		b, err := f.svc.BeginRegistration(f.ctx, nsPortal, userA, bindA)
		if err != nil {
			t.Fatal(err)
		}
		if err := finish(b.Ceremony, a.create(b.Options)); !errors.Is(err, ErrCeremonyInvalid) {
			t.Fatalf("%s mismatch: %v", name, err)
		}
	}
	if rows, _ := f.repo.ListByUser(f.ctx, userA); len(rows) != 0 {
		t.Fatalf("a refused ceremony stored %d rows", len(rows))
	}
}

func TestCredentialOfAnotherUserRefused(t *testing.T) {
	f := newFixture(t)
	f.register(userA, bindA)
	bAuth, _ := f.register(userB, bindB)
	bAuth.count = 1
	lb := f.beginLogin(userA)
	if err := f.svc.FinishLogin(f.ctx, nsPortal, userA, loginBind, lb.Ceremony, bAuth.get(lb.Options)); !errors.Is(err, ErrVerifyFailed) {
		t.Fatalf("B's credential for A: %v", err)
	}
}

func TestUnknownCredentialRefused(t *testing.T) {
	f := newFixture(t)
	f.register(userA, bindA)
	stranger := newVAuthenticator(t, testRPID, testPortalOrigin)
	rows, _ := f.repo.ListByUser(f.ctx, userA)
	stranger.handle = rows[0].UserHandle
	lb := f.beginLogin(userA)
	if err := f.svc.FinishLogin(f.ctx, nsPortal, userA, loginBind, lb.Ceremony, stranger.get(lb.Options)); !errors.Is(err, ErrVerifyFailed) {
		t.Fatalf("unknown credential: %v", err)
	}
}

func TestWrongOriginRefused(t *testing.T) {
	f := newFixture(t)
	// Registration from a foreign origin.
	a := newVAuthenticator(t, testRPID, testOtherOrigin)
	b, _ := f.svc.BeginRegistration(f.ctx, nsPortal, userA, bindA)
	if _, err := f.svc.FinishRegistration(f.ctx, nsPortal, userA, bindA, b.Ceremony, "", a.create(b.Options)); !errors.Is(err, ErrVerifyFailed) {
		t.Fatalf("registration wrong origin: %v", err)
	}
	// The console origin is not accepted for a portal ceremony either.
	a2, _ := f.register(userA, bindA)
	a2.origin = "https://console.id.example.com"
	lb := f.beginLogin(userA)
	if err := f.svc.FinishLogin(f.ctx, nsPortal, userA, loginBind, lb.Ceremony, a2.get(lb.Options)); !errors.Is(err, ErrVerifyFailed) {
		t.Fatalf("login wrong origin: %v", err)
	}
}

func TestRPIDMismatchRefused(t *testing.T) {
	f := newFixture(t)
	a := newVAuthenticator(t, testOtherRPID, testPortalOrigin)
	b, _ := f.svc.BeginRegistration(f.ctx, nsPortal, userA, bindA)
	if _, err := f.svc.FinishRegistration(f.ctx, nsPortal, userA, bindA, b.Ceremony, "", a.create(b.Options)); !errors.Is(err, ErrVerifyFailed) {
		t.Fatalf("registration rp id hash: %v", err)
	}
	a2, _ := f.register(userA, bindA)
	a2.rpID = testOtherRPID
	a2.count = 1
	lb := f.beginLogin(userA)
	if err := f.svc.FinishLogin(f.ctx, nsPortal, userA, loginBind, lb.Ceremony, a2.get(lb.Options)); !errors.Is(err, ErrVerifyFailed) {
		t.Fatalf("login rp id hash: %v", err)
	}
}

func TestRPChangedMidCeremonyRefused(t *testing.T) {
	f := newFixture(t)
	a, _ := f.register(userA, bindA)
	lb := f.beginLogin(userA)
	f.urls.override.Store("example.com")
	a.count = 1
	if err := f.svc.FinishLogin(f.ctx, nsPortal, userA, loginBind, lb.Ceremony, a.get(lb.Options)); !errors.Is(err, ErrCeremonyInvalid) {
		t.Fatalf("rp changed: %v", err)
	}
}

func TestSignCountRegressionRefused(t *testing.T) {
	f := newFixture(t)
	a, _ := f.register(userA, bindA)
	a.count = 5
	lb := f.beginLogin(userA)
	if err := f.svc.FinishLogin(f.ctx, nsPortal, userA, loginBind, lb.Ceremony, a.get(lb.Options)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []uint32{3, 5} {
		a.count = c
		lb := f.beginLogin(userA)
		if err := f.svc.FinishLogin(f.ctx, nsPortal, userA, loginBind, lb.Ceremony, a.get(lb.Options)); !errors.Is(err, ErrVerifyFailed) {
			t.Fatalf("count %d after 5: %v", c, err)
		}
	}
}

// alwaysRecords hides the repository's own counter guard, so the service's
// CloneWarning check is the only thing that can refuse a regression.
type alwaysRecords struct{ Repository }

func (alwaysRecords) RecordUse(context.Context, int64, int64, uint32, Flags, time.Time) (bool, error) {
	return true, nil
}

func TestCloneWarningRefusedWithoutRepoGuard(t *testing.T) {
	f := newFixture(t)
	a, _ := f.register(userA, bindA)
	a.count = 5
	lb := f.beginLogin(userA)
	if err := f.svc.FinishLogin(f.ctx, nsPortal, userA, loginBind, lb.Ceremony, a.get(lb.Options)); err != nil {
		t.Fatal(err)
	}
	f.svc.repo = alwaysRecords{f.repo}
	a.count = 2
	lb = f.beginLogin(userA)
	if err := f.svc.FinishLogin(f.ctx, nsPortal, userA, loginBind, lb.Ceremony, a.get(lb.Options)); !errors.Is(err, ErrVerifyFailed) {
		t.Fatalf("clone warning ignored: %v", err)
	}
}

func TestZeroCounterAuthenticatorsKeepWorking(t *testing.T) {
	f := newFixture(t)
	a, _ := f.register(userA, bindA)
	for i := 0; i < 2; i++ {
		lb := f.beginLogin(userA)
		if err := f.svc.FinishLogin(f.ctx, nsPortal, userA, loginBind, lb.Ceremony, a.get(lb.Options)); err != nil {
			t.Fatalf("zero-counter login %d: %v", i, err)
		}
	}
}

func TestPerUserLimit(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < MaxPerUser; i++ {
		f.register(userA, bindA)
	}
	if _, err := f.svc.BeginRegistration(f.ctx, nsPortal, userA, bindA); !errors.Is(err, ErrLimitReached) {
		t.Fatalf("11th: %v", err)
	}
}

func TestNameValidation(t *testing.T) {
	f := newFixture(t)
	_, v := f.register(userA, bindA)
	if v.Name != "Passkey 1" {
		t.Fatalf("default name = %q", v.Name)
	}
	for _, bad := range []string{strings.Repeat("x", MaxNameLen+1), "a\x00b", "\xff", "   "} {
		if _, err := f.svc.Rename(f.ctx, userA, v.ID, bad); !errors.Is(err, ErrNameInvalid) {
			t.Fatalf("rename %q: %v", bad, err)
		}
	}
	if _, err := f.svc.Rename(f.ctx, userA, v.ID, strings.Repeat("é", MaxNameLen)); err != nil {
		t.Fatalf("64 runes: %v", err)
	}
	if _, err := f.svc.Rename(f.ctx, userB, v.ID, "mine now"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rename another user's passkey: %v", err)
	}
}

func TestDeleteLastCallsHook(t *testing.T) {
	f := newFixture(t)
	_, v1 := f.register(userA, bindA)
	_, v2 := f.register(userA, bindA)
	if _, err := f.svc.Delete(f.ctx, userB, v1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete another user's passkey: %v", err)
	}
	if _, err := f.svc.Delete(f.ctx, userA, v1.ID); err != nil {
		t.Fatal(err)
	}
	if len(f.removed) != 0 {
		t.Fatal("hook ran while a passkey remains")
	}
	if _, err := f.svc.Delete(f.ctx, userA, v2.ID); err != nil {
		t.Fatal(err)
	}
	if len(f.removed) != 1 || f.removed[0] != userA {
		t.Fatalf("hook calls = %v", f.removed)
	}
	if has, _ := f.svc.Has(f.ctx, userA); has {
		t.Fatal("still has passkeys")
	}
}

func TestDeletedPasskeyNoLongerVerifies(t *testing.T) {
	f := newFixture(t)
	a, v := f.register(userA, bindA)
	f.register(userA, bindA)
	lb := f.beginLogin(userA)
	if _, err := f.svc.Delete(f.ctx, userA, v.ID); err != nil {
		t.Fatal(err)
	}
	a.count = 1
	if err := f.svc.FinishLogin(f.ctx, nsPortal, userA, loginBind, lb.Ceremony, a.get(lb.Options)); !errors.Is(err, ErrVerifyFailed) {
		t.Fatalf("deleted passkey: %v", err)
	}
}

func TestConsoleOutsideRPIDUnavailable(t *testing.T) {
	f := newFixture(t)
	f.urls.console.Store("https://admin.example.org")
	if f.svc.Available(f.ctx, nsConsole) {
		t.Fatal("console outside the RP ID reported available")
	}
	if _, err := f.svc.BeginRegistration(f.ctx, nsConsole, userA, bindA); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("begin on console: %v", err)
	}
	f.register(userA, bindA)
	if _, err := f.svc.BeginLogin(f.ctx, nsConsole, userA, loginBind); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("login on console: %v", err)
	}
	if !f.svc.Available(f.ctx, nsPortal) {
		t.Fatal("portal must stay available")
	}
}

func TestConsoleOnSubdomainWithOverride(t *testing.T) {
	f := newFixture(t)
	f.urls.console.Store("https://console.example.com")
	if f.svc.Available(f.ctx, nsConsole) {
		t.Fatal("sibling console available without override")
	}
	f.urls.override.Store("example.com")
	if !f.svc.Available(f.ctx, nsConsole) {
		t.Fatal("console under the override RP ID unavailable")
	}
	a := newVAuthenticator(t, "example.com", "https://console.example.com")
	b, err := f.svc.BeginRegistration(f.ctx, nsConsole, userA, bindA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.FinishRegistration(f.ctx, nsConsole, userA, bindA, b.Ceremony, "", a.create(b.Options)); err != nil {
		t.Fatalf("console registration: %v", err)
	}
}

func TestNoRPResolvesFailsClosed(t *testing.T) {
	f := newFixture(t)
	for _, p := range []string{"", "http://id.example.com", "https://10.0.0.1", "ftp://id.example.com"} {
		f.urls.portal.Store(p)
		if f.svc.Available(f.ctx, nsPortal) {
			t.Fatalf("portal %q reported available", p)
		}
		if _, err := f.svc.BeginRegistration(f.ctx, nsPortal, userA, bindA); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("portal %q: %v", p, err)
		}
	}
	f.urls.portal.Store(testPortalURL)
	f.urls.override.Store("example.org")
	if f.svc.Available(f.ctx, nsPortal) {
		t.Fatal("an override that no longer fits the portal must fail closed")
	}
}
