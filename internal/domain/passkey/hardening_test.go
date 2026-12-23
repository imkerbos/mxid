package passkey

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/pkg/tenantscope"
)

// ---- repository: every write and read is keyed by the owner ----

// The stored counter must go up for a use to be recorded. The library's own
// CloneWarning also refuses a regression, which is why a service-level test
// cannot tell whether the repository still enforces it; this one asks the
// repository directly, which is the guard against two concurrent assertions
// carrying the same counter.
func TestRecordUseRequiresAHigherCounter(t *testing.T) {
	f := newFixture(t)
	a, v := f.register(userA, bindA)
	a.count = 5
	lb := f.beginLogin(userA)
	if err := f.svc.FinishLogin(f.ctx, nsPortal, userA, loginBind, lb.Ceremony, a.get(lb.Options)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []uint32{5, 4, 0} {
		ok, err := f.repo.RecordUse(f.ctx, userA, v.ID, c, Flags{}, time.Now())
		if err != nil || ok {
			t.Fatalf("RecordUse(%d) after 5 = %v, %v; want refused", c, ok, err)
		}
	}
	if ok, err := f.repo.RecordUse(f.ctx, userA, v.ID, 6, Flags{}, time.Now()); err != nil || !ok {
		t.Fatalf("RecordUse(6) after 5 = %v, %v", ok, err)
	}
	// Authenticators that never count stay usable.
	_, z := f.register(userB, bindB)
	for i := 0; i < 2; i++ {
		if ok, err := f.repo.RecordUse(f.ctx, userB, z.ID, 0, Flags{}, time.Now()); err != nil || !ok {
			t.Fatalf("zero counter use %d = %v, %v", i, ok, err)
		}
	}
}

func TestRepositoryScopesEveryRowToItsOwner(t *testing.T) {
	f := newFixture(t)
	_, pa := f.register(userA, bindA)
	_, pb := f.register(userB, bindB)

	// Get: id AND user_id. With "OR", A could read B's row by its id.
	if _, err := f.repo.Get(f.ctx, userA, pb.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("A reads B's passkey: %v", err)
	}
	if _, err := f.repo.Get(f.ctx, userB, pa.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("B reads A's passkey: %v", err)
	}
	if p, err := f.repo.Get(f.ctx, userA, pa.ID); err != nil || p.ID != pa.ID {
		t.Fatalf("A reads own passkey: %+v %v", p, err)
	}

	// Rename: B cannot rename A's passkey (IDOR).
	if ok, err := f.repo.Rename(f.ctx, userB, pa.ID, "pwned"); err != nil || ok {
		t.Fatalf("B renames A's passkey: %v %v", ok, err)
	}
	if _, err := f.svc.Rename(f.ctx, userB, pa.ID, "pwned"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("service rename across users: %v", err)
	}
	if p, _ := f.repo.Get(f.ctx, userA, pa.ID); p == nil || p.Name == "pwned" {
		t.Fatalf("A's passkey was renamed by B: %+v", p)
	}

	// Delete: B cannot delete A's passkey.
	if ok, err := f.repo.Delete(f.ctx, userB, pa.ID); err != nil || ok {
		t.Fatalf("B deletes A's passkey: %v %v", ok, err)
	}
	if n, _ := f.repo.CountByUser(f.ctx, userA); n != 1 {
		t.Fatalf("A has %d passkeys after B's delete, want 1", n)
	}
}

func TestUsersWithPasskeysIsTenantScoped(t *testing.T) {
	f := newFixture(t)
	f.register(userA, bindA)
	// userB's passkey lives in another tenant.
	ctx2 := tenantscope.WithTenant(context.Background(), testTenant+1)
	a := newVAuthenticator(t, testRPID, testPortalOrigin)
	b, err := f.svc.BeginRegistration(ctx2, nsPortal, userB, bindB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.FinishRegistration(ctx2, nsPortal, userB, bindB, b.Ceremony, "", a.create(b.Options)); err != nil {
		t.Fatal(err)
	}
	got, err := f.svc.UsersWithPasskeys(f.ctx, []int64{userA, userB, 9999})
	if err != nil {
		t.Fatal(err)
	}
	if !got[userA] || got[userB] || len(got) != 1 {
		t.Fatalf("UsersWithPasskeys = %v, want only userA", got)
	}
	if got, _ := f.svc.UsersWithPasskeys(f.ctx, nil); len(got) != 0 {
		t.Fatalf("empty list = %v", got)
	}
}

// ---- relying party ----

func TestWithinRPIDOnALabelBoundary(t *testing.T) {
	if withinRPID("evilexample.com", "example.com") {
		t.Fatal("evilexample.com is not within example.com")
	}
	if !withinRPID("console.example.com", "example.com") || !withinRPID("example.com", "example.com") {
		t.Fatal("subdomain / same host must be within")
	}
	src := RPSource{
		PortalURL:  func(context.Context) string { return "https://id.example.com" },
		ConsoleURL: func(context.Context) string { return "https://evilexample.com" },
		Override:   func(context.Context) string { return "example.com" },
	}
	if _, err := src.Resolve(context.Background(), nsConsole); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("console on evilexample.com under RP ID example.com: %v", err)
	}
}

func TestOriginNormalisation(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		portal, wantOrigin, wantRPID string
	}{
		{"https://id.example.com:443", "https://id.example.com", "id.example.com"},
		{"https://ID.Example.com:443/portal", "https://id.example.com", "id.example.com"},
		{"http://localhost:80", "http://localhost", "localhost"},
		{"https://id.example.com:8443", "https://id.example.com:8443", "id.example.com"},
		{"http://localhost:5173", "http://localhost:5173", "localhost"},
		// A non-ASCII host is served as its A-label: that is the string the
		// browser puts in clientDataJSON.origin and compares the RP ID with.
		{"https://bücher.example", "https://xn--bcher-kva.example", "xn--bcher-kva.example"},
		{"https://ид.example.com:443", "https://xn--d1ah.example.com", "xn--d1ah.example.com"},
	} {
		rp, err := RPSource{PortalURL: func(context.Context) string { return tc.portal }}.Resolve(ctx, nsPortal)
		if err != nil {
			t.Fatalf("%s: %v", tc.portal, err)
		}
		if rp.ID != tc.wantRPID || len(rp.Origins) != 1 || rp.Origins[0] != tc.wantOrigin {
			t.Errorf("%s: rp = %+v, want id %q origin %q", tc.portal, rp, tc.wantRPID, tc.wantOrigin)
		}
	}
	// A host that does not convert is unusable, not passed through.
	if _, err := (RPSource{PortalURL: func(context.Context) string { return "https://a\u200d\u0301b.example" }}).Resolve(ctx, nsPortal); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("invalid IDN host: %v", err)
	}
	// An override on an IDN portal is given (and validated) in A-label form.
	if err := ValidateRPIDOverride("xn--bcher-kva.example", PortalHost("https://id.bücher.example")); err != nil {
		t.Fatalf("A-label parent override: %v", err)
	}
}

func TestRPIDOverrideRejectsPublicSuffixes(t *testing.T) {
	for _, tc := range []struct{ override, portal string }{
		{"com", "id.example.com"},
		{"co.uk", "id.example.co.uk"},
		{"github.io", "id.example.github.io"},
		{"appspot.com", "id.example.appspot.com"},
	} {
		if err := ValidateRPIDOverride(tc.override, tc.portal); !errors.Is(err, ErrRPIDInvalid) {
			t.Errorf("override %q for %q: %v, want ErrRPIDInvalid", tc.override, tc.portal, err)
		}
	}
	for _, tc := range []struct{ override, portal string }{
		{"example.co.uk", "id.example.co.uk"},
		{"example.github.io", "id.example.github.io"},
		{"example.com", "id.example.com"},
		{"localhost", "localhost"},
	} {
		if err := ValidateRPIDOverride(tc.override, tc.portal); err != nil {
			t.Errorf("override %q for %q: %v", tc.override, tc.portal, err)
		}
	}
}

// The RP is resolved again at finish. Without that, a ceremony begun under one
// RP ID could store a credential created for another one.
func TestFinishRegistrationRechecksTheRPID(t *testing.T) {
	f := newFixture(t)
	b, err := f.svc.BeginRegistration(f.ctx, nsPortal, userA, bindA)
	if err != nil {
		t.Fatal(err)
	}
	f.urls.override.Store("example.com")
	// The authenticator signs for the NEW RP ID, so only the re-check refuses.
	a := newVAuthenticator(t, "example.com", testPortalOrigin)
	if _, err := f.svc.FinishRegistration(f.ctx, nsPortal, userA, bindA, b.Ceremony, "", a.create(b.Options)); !errors.Is(err, ErrCeremonyInvalid) {
		t.Fatalf("RP changed between begin and finish: %v, want ErrCeremonyInvalid", err)
	}
	if n, _ := f.repo.CountByUser(f.ctx, userA); n != 0 {
		t.Fatalf("credential stored under a changed RP ID (%d rows)", n)
	}
}

// ---- ceremonies: one live record per binding ----

func countKeys(f *fixture, prefix string) int {
	n := 0
	for _, k := range f.mr.Keys() {
		if strings.HasPrefix(k, prefix) {
			n++
		}
	}
	return n
}

func TestBeginReplacesThePreviousCeremonyForTheBinding(t *testing.T) {
	f := newFixture(t)
	a := newVAuthenticator(t, testRPID, testPortalOrigin)
	first, err := f.svc.BeginRegistration(f.ctx, nsPortal, userA, bindA)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if _, err := f.svc.BeginRegistration(f.ctx, nsPortal, userA, bindA); err != nil {
			t.Fatal(err)
		}
	}
	if n := countKeys(f, ceremonyPrefix); n != 1 {
		t.Fatalf("%d live registration ceremonies for one binding, want 1", n)
	}
	if _, err := f.svc.FinishRegistration(f.ctx, nsPortal, userA, bindA, first.Ceremony, "", a.create(first.Options)); !errors.Is(err, ErrCeremonyInvalid) {
		t.Fatalf("superseded ceremony finished: %v", err)
	}
	last, err := f.svc.BeginRegistration(f.ctx, nsPortal, userA, bindA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.FinishRegistration(f.ctx, nsPortal, userA, bindA, last.Ceremony, "", a.create(last.Options)); err != nil {
		t.Fatalf("latest ceremony: %v", err)
	}

	// Login ceremonies likewise; another binding keeps its own.
	a.count = 1
	firstLogin := f.beginLogin(userA)
	for i := 0; i < 20; i++ {
		f.beginLogin(userA)
	}
	other, err := f.svc.BeginLogin(f.ctx, nsPortal, userA, "stepup:other-session")
	if err != nil {
		t.Fatal(err)
	}
	if n := countKeys(f, ceremonyPrefix); n != 2 {
		t.Fatalf("%d live ceremonies, want 2 (one per binding)", n)
	}
	if err := f.svc.FinishLogin(f.ctx, nsPortal, userA, loginBind, firstLogin.Ceremony, a.get(firstLogin.Options)); !errors.Is(err, ErrCeremonyInvalid) {
		t.Fatalf("superseded login ceremony: %v", err)
	}
	if err := f.svc.FinishLogin(f.ctx, nsPortal, userA, "stepup:other-session", other.Ceremony, a.get(other.Options)); err != nil {
		t.Fatalf("other binding's ceremony: %v", err)
	}
}

// ---- concurrency: the cap and the user handle ----

func fileFixture(t *testing.T) *fixture {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "passkey.db") + "?_pragma=busy_timeout(20000)&_pragma=journal_mode(WAL)"
	return newFixtureDSN(t, dsn)
}

type pendingRegistration struct {
	binding string
	token   string
	body    []byte
}

// Two first registrations begun before either finishes must end with one
// handle for the user: the handle is what a later passwordless login maps back
// to the account.
func TestConcurrentFirstRegistrationsShareOneHandle(t *testing.T) {
	f := newFixture(t)
	var pend []pendingRegistration
	for _, bind := range []string{"register:s1", "register:s2"} {
		b, err := f.svc.BeginRegistration(f.ctx, nsPortal, userA, bind)
		if err != nil {
			t.Fatal(err)
		}
		a := newVAuthenticator(t, testRPID, testPortalOrigin)
		pend = append(pend, pendingRegistration{bind, b.Ceremony, a.create(b.Options)})
	}
	for _, p := range pend {
		if _, err := f.svc.FinishRegistration(f.ctx, nsPortal, userA, p.binding, p.token, "", p.body); err != nil {
			t.Fatalf("finish %s: %v", p.binding, err)
		}
	}
	rows, _ := f.repo.ListByUser(f.ctx, userA)
	if len(rows) != 2 || !bytes.Equal(rows[0].UserHandle, rows[1].UserHandle) {
		t.Fatalf("two first registrations stored different user handles")
	}
	var n int64
	f.db.WithContext(f.ctx).Model(&UserHandle{}).Where("user_id = ?", userA).Count(&n)
	if n != 1 {
		t.Fatalf("%d handle rows for one user", n)
	}
}

func TestConcurrentBeginsConvergeOnOneHandle(t *testing.T) {
	f := fileFixture(t)
	const n = 12
	handles := make([]string, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			b, err := f.svc.BeginRegistration(f.ctx, nsPortal, userA, fmt.Sprintf("register:c%d", i))
			if err != nil {
				t.Errorf("begin %d: %v", i, err)
				return
			}
			handles[i] = decodeOpts[creationOpts](t, b.Options).PublicKey.User.ID
		}(i)
	}
	wg.Wait()
	for i := 1; i < n; i++ {
		if handles[i] != handles[0] {
			t.Fatalf("concurrent begins offered different user handles: %q vs %q", handles[i], handles[0])
		}
	}
}

// Concurrent finishes at MaxPerUser-1 may add exactly one passkey.
func TestConcurrentFinishesCannotExceedTheCap(t *testing.T) {
	f := fileFixture(t)
	for i := 0; i < MaxPerUser-1; i++ {
		f.register(userA, bindA)
	}
	const n = 8
	var pend []pendingRegistration
	for i := 0; i < n; i++ {
		bind := fmt.Sprintf("register:race%d", i)
		b, err := f.svc.BeginRegistration(f.ctx, nsPortal, userA, bind)
		if err != nil {
			t.Fatal(err)
		}
		a := newVAuthenticator(t, testRPID, testPortalOrigin)
		pend = append(pend, pendingRegistration{bind, b.Ceremony, a.create(b.Options)})
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok, limited := 0, 0
	start := make(chan struct{})
	for _, p := range pend {
		wg.Add(1)
		go func(p pendingRegistration) {
			defer wg.Done()
			<-start
			_, err := f.svc.FinishRegistration(f.ctx, nsPortal, userA, p.binding, p.token, "", p.body)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrLimitReached):
				limited++
			default:
				t.Errorf("finish %s: %v", p.binding, err)
			}
		}(p)
	}
	close(start)
	wg.Wait()
	if c, _ := f.repo.CountByUser(f.ctx, userA); c != MaxPerUser || ok != 1 || limited != n-1 {
		t.Fatalf("after %d concurrent finishes: %d stored, %d accepted, %d refused; want %d, 1, %d",
			n, c, ok, limited, MaxPerUser, n-1)
	}
}

// ---- no internal error may come back as success ----

type failingRepo struct {
	Repository
	listErr, recordErr, createErr error
}

func (r *failingRepo) ListByUser(ctx context.Context, userID int64) ([]*Passkey, error) {
	if r.listErr != nil {
		return nil, r.listErr
	}
	return r.Repository.ListByUser(ctx, userID)
}

func (r *failingRepo) RecordUse(ctx context.Context, userID, id int64, c uint32, fl Flags, at time.Time) (bool, error) {
	if r.recordErr != nil {
		return false, r.recordErr
	}
	return r.Repository.RecordUse(ctx, userID, id, c, fl, at)
}

func (r *failingRepo) CreateCapped(ctx context.Context, p *Passkey, max int64) error {
	if r.createErr != nil {
		return r.createErr
	}
	return r.Repository.CreateCapped(ctx, p, max)
}

func TestFinishInternalErrorsAreNeverSuccess(t *testing.T) {
	errDB := errors.New("db down")
	for name, setup := range map[string]func(f *fixture){
		"credential lookup fails": func(f *fixture) { f.svc.repo = &failingRepo{Repository: f.repo, listErr: errDB} },
		"counter write fails":     func(f *fixture) { f.svc.repo = &failingRepo{Repository: f.repo, recordErr: errDB} },
		"ceremony store down":     func(f *fixture) { f.mr.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			a, _ := f.register(userA, bindA)
			a.count = 1
			lb := f.beginLogin(userA)
			resp := a.get(lb.Options)
			setup(f)
			err := f.svc.FinishLogin(f.ctx, nsPortal, userA, loginBind, lb.Ceremony, resp)
			if err == nil {
				t.Fatal("an internal failure verified the assertion")
			}
			if IsVerificationFailure(err) {
				t.Fatalf("internal failure reported as a wrong answer: %v", err)
			}
			// Through the engine seam too.
			if err := f.svc.AuthnVerifier().FinishLogin(f.ctx, nsPortal, userA, loginBind, lb.Ceremony, resp); err == nil {
				t.Fatal("adapter turned an internal failure into success")
			}
		})
	}
	t.Run("registration insert fails", func(t *testing.T) {
		f := newFixture(t)
		b, err := f.svc.BeginRegistration(f.ctx, nsPortal, userA, bindA)
		if err != nil {
			t.Fatal(err)
		}
		f.svc.repo = &failingRepo{Repository: f.repo, createErr: errDB}
		a := newVAuthenticator(t, testRPID, testPortalOrigin)
		if v, err := f.svc.FinishRegistration(f.ctx, nsPortal, userA, bindA, b.Ceremony, "", a.create(b.Options)); err == nil || v != nil {
			t.Fatalf("failed insert reported success: %+v %v", v, err)
		}
	})
}

// The relying party can stop resolving between begin and finish (a settings
// change). The engine answers that with its 403 "unavailable" only if the
// adapter hands it the engine's own sentinel.
func TestAdapterMapsUnavailableToTheEngineSentinel(t *testing.T) {
	f := newFixture(t)
	a, _ := f.register(userA, bindA)
	a.count = 1
	v := f.svc.AuthnVerifier()
	tok, opts, err := v.BeginLogin(f.ctx, nsPortal, userA, loginBind)
	if err != nil {
		t.Fatal(err)
	}
	resp := a.get(opts)
	f.urls.portal.Store("")
	if err := v.FinishLogin(f.ctx, nsPortal, userA, loginBind, tok, resp); !errors.Is(err, authn.ErrPasskeyUnavailable) {
		t.Fatalf("finish after the RP went away: %v", err)
	}
	if _, _, err := v.BeginLogin(f.ctx, nsPortal, userA, loginBind); !errors.Is(err, authn.ErrPasskeyUnavailable) {
		t.Fatalf("begin without an RP: %v", err)
	}
}

// The same race at the repository, without the ceremony crypto in front of it,
// so many inserts really meet between the count and the insert. Several users
// in a row, each starting one below the cap.
func TestCreateCappedRefusesAForeignHandle(t *testing.T) {
	f := newFixture(t)
	p := &Passkey{ID: 1, UserID: 3999, UserHandle: []byte("x"), CredentialID: []byte("c"), PublicKey: []byte{1}, Name: "k", CreatedAt: time.Now()}
	if err := f.repo.CreateCapped(f.ctx, p, MaxPerUser); !errors.Is(err, ErrCeremonyInvalid) {
		t.Fatalf("insert without a stored handle: %v", err)
	}
	if _, err := f.repo.EnsureHandle(f.ctx, 3999, []byte("stored")); err != nil {
		t.Fatal(err)
	}
	if err := f.repo.CreateCapped(f.ctx, p, MaxPerUser); !errors.Is(err, ErrCeremonyInvalid) {
		t.Fatalf("insert with a handle other than the stored one: %v", err)
	}
}

func TestCreateCappedHoldsUnderContention(t *testing.T) {
	f := fileFixture(t)
	var next int64 = 900000
	mk := func(user int64, handle []byte) *Passkey {
		next++
		id := next
		return &Passkey{
			ID: id, UserID: user, UserHandle: handle, CredentialID: []byte(fmt.Sprintf("cred-%d", id)),
			PublicKey: []byte{1}, Name: "k", CreatedAt: time.Now(),
		}
	}
	for round := 0; round < 20; round++ {
		user := int64(3000 + round)
		h, err := f.repo.EnsureHandle(f.ctx, user, []byte(fmt.Sprintf("handle-%d", user)))
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < MaxPerUser-1; i++ {
			if err := f.repo.CreateCapped(f.ctx, mk(user, h), MaxPerUser); err != nil {
				t.Fatal(err)
			}
		}
		const n = 24
		rows := make([]*Passkey, n)
		for i := range rows {
			rows[i] = mk(user, h)
		}
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(p *Passkey) {
				defer wg.Done()
				<-start
				if err := f.repo.CreateCapped(f.ctx, p, MaxPerUser); err != nil && !errors.Is(err, ErrLimitReached) {
					t.Errorf("insert: %v", err)
				}
			}(rows[i])
		}
		close(start)
		wg.Wait()
		if c, _ := f.repo.CountByUser(f.ctx, user); c != MaxPerUser {
			t.Fatalf("round %d: %d passkeys stored, cap is %d", round, c, MaxPerUser)
		}
	}
}
