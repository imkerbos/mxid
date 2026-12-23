package passkey

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/pkg/authz"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/event"
)

type permBindings map[int64]map[string]struct{}

func (p permBindings) EffectiveBindingsForUser(_ context.Context, _, userID int64) ([]authz.EffectiveBinding, error) {
	return []authz.EffectiveBinding{{RoleID: 1, Permissions: p[userID], Source: "direct", ScopeType: authz.ScopeGlobal}}, nil
}

func perms(ps ...string) map[string]struct{} {
	m := map[string]struct{}{}
	for _, p := range ps {
		m[p] = struct{}{}
	}
	return m
}

// events collects what the handlers publish (the bus delivers asynchronously).
type events struct{ ch chan event.Event }

func newEvents(bus *event.Bus, types ...string) *events {
	e := &events{ch: make(chan event.Event, 16)}
	for _, typ := range types {
		bus.Subscribe(typ, func(_ context.Context, ev event.Event) { e.ch <- ev })
	}
	return e
}

// payload returns the event's payload map.
func payload(ev event.Event) map[string]any {
	m, _ := ev.Payload.(map[string]any)
	return m
}

func (e *events) next(t *testing.T) event.Event {
	t.Helper()
	select {
	case ev := <-e.ch:
		return ev
	case <-time.After(2 * time.Second):
		t.Fatal("no audit event published")
		return event.Event{}
	}
}

func (e *events) none(t *testing.T) {
	t.Helper()
	select {
	case ev := <-e.ch:
		t.Fatalf("unexpected event %s %v", ev.Type, ev.Payload)
	case <-time.After(100 * time.Millisecond):
	}
}

type selfEnv struct {
	f      *fixture
	r      *gin.Engine
	bus    *event.Bus
	fresh  bool
	hasMFA func(ctx context.Context, userID int64) (bool, error)
	// cleared are the sessions kept by ClearOtherStepUps calls.
	cleared []string
	// enrolPending is the session's mandatory-enrolment flag and hasPassword
	// the account's usable-password state: together they decide whether a
	// first passkey needs a step-up (authn.EnrolGate). The default is a
	// forced-enrolment session right after a password login, hence fresh.
	enrolPending bool
	hasPassword  bool
}

func newSelfEnv(t *testing.T, user int64, sid string) *selfEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	env := &selfEnv{f: newFixture(t), bus: event.NewBus(nil), fresh: true, enrolPending: true, hasPassword: true}
	env.hasMFA = func(ctx context.Context, uid int64) (bool, error) { return env.f.svc.Has(ctx, uid) }
	h := NewSelfHandler(env.f.svc, SelfDeps{
		Namespace:   nsPortal,
		HasMFA:      func(ctx context.Context, uid int64) (bool, error) { return env.hasMFA(ctx, uid) },
		StepUpFresh: func(*gin.Context) bool { return env.fresh },
		HasLocalPassword: func(context.Context, int64, int64) (bool, error) {
			return env.hasPassword, nil
		},
		ClearOtherStepUps: func(_ context.Context, _ int64, keep string) {
			env.cleared = append(env.cleared, keep)
		},
		Bus: env.bus,
	})
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Request = c.Request.WithContext(env.f.ctx)
		c.Set(authn.CtxUserID, user)
		c.Set(authn.CtxTenantID, testTenant)
		c.Set(authn.CtxSessionID, sid)
		c.Set(authn.CtxMFAEnrollPending, env.enrolPending)
		c.Next()
	})
	h.Register(r.Group(""))
	env.r = r
	return env
}

func do(r *gin.Engine, method, path string, body any, hdr ...string) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if s, ok := body.(string); ok {
		buf.WriteString(s)
	} else if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(hdr); i += 2 {
		if hdr[i] == "Host" {
			req.Host = hdr[i+1]
			continue
		}
		req.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

type envelope struct {
	Code int             `json:"code"`
	Data json.RawMessage `json:"data"`
}

func decode(t *testing.T, w *httptest.ResponseRecorder) envelope {
	t.Helper()
	var e envelope
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil {
		t.Fatalf("body %q: %v", w.Body.String(), err)
	}
	return e
}

func (env *selfEnv) registerHTTP(t *testing.T, extra map[string]any, hdr ...string) (*vAuthenticator, *httptest.ResponseRecorder) {
	t.Helper()
	w := do(env.r, http.MethodPost, "/security/mfa/passkeys/register/begin", nil, hdr...)
	if w.Code != http.StatusOK {
		t.Fatalf("begin: %d %s", w.Code, w.Body.String())
	}
	var b struct {
		Ceremony string          `json:"ceremony"`
		Options  json.RawMessage `json:"options"`
	}
	_ = json.Unmarshal(decode(t, w).Data, &b)
	a := newVAuthenticator(t, testRPID, testPortalOrigin)
	body := map[string]any{"ceremony": b.Ceremony, "name": "Key", "credential": json.RawMessage(a.create(b.Options))}
	for k, v := range extra {
		body[k] = v
	}
	return a, do(env.r, http.MethodPost, "/security/mfa/passkeys/register/finish", body, hdr...)
}

func TestSelfRegisterIdentityFromSessionOnly(t *testing.T) {
	env := newSelfEnv(t, userA, "sid-a")
	ev := newEvents(env.bus, event.MFAEnabled)
	// A user_id in the body is a request, not a fact.
	_, w := env.registerHTTP(t, map[string]any{"user_id": strconv.FormatInt(userB, 10), "userId": userB})
	if w.Code != http.StatusOK {
		t.Fatalf("finish: %d %s", w.Code, w.Body.String())
	}
	if n, _ := env.f.repo.CountByUser(env.f.ctx, userA); n != 1 {
		t.Fatalf("session user has %d passkeys, want 1", n)
	}
	if n, _ := env.f.repo.CountByUser(env.f.ctx, userB); n != 0 {
		t.Fatalf("body user_id got %d passkeys", n)
	}
	got := ev.next(t)
	if payload(got)["user_id"] != userA || payload(got)["type"] != TypeWebAuthn {
		t.Fatalf("audit payload = %v", got.Payload)
	}
	for k := range payload(got) {
		switch k {
		case "user_id", "tenant_id", "type", "passkey_id", "name":
		default:
			t.Fatalf("audit payload carries %q", k)
		}
	}
	// A first factor ends the other sessions' windows; an additional one is
	// not a new account state and leaves them alone.
	if len(env.cleared) != 1 || env.cleared[0] != "sid-a" {
		t.Fatalf("first factor cleared others keeping %v, want sid-a", env.cleared)
	}
	if _, w := env.registerHTTP(t, nil); w.Code != http.StatusOK || len(env.cleared) != 1 {
		t.Fatalf("second passkey: %d, cleared %v", w.Code, env.cleared)
	}
}

func TestSelfRegisterRPIDNotFromHost(t *testing.T) {
	env := newSelfEnv(t, userA, "sid-a")
	w := do(env.r, http.MethodPost, "/security/mfa/passkeys/register/begin", nil,
		"Host", testOtherRPID, "X-Forwarded-Host", testOtherRPID, "X-Forwarded-Proto", "https", "Origin", testOtherOrigin)
	if w.Code != http.StatusOK {
		t.Fatalf("begin: %d %s", w.Code, w.Body.String())
	}
	var b struct {
		Options json.RawMessage `json:"options"`
	}
	_ = json.Unmarshal(decode(t, w).Data, &b)
	o := decodeOpts[creationOpts](t, b.Options)
	if o.PublicKey.RP.ID != testRPID {
		t.Fatalf("rp.id = %q, taken from the request instead of settings", o.PublicKey.RP.ID)
	}
}

func TestSelfSecondFactorNeedsStepUp(t *testing.T) {
	env := newSelfEnv(t, userA, "sid-a")
	// First factor right after a password login: no extra prompt.
	if _, w := env.registerHTTP(t, nil); w.Code != http.StatusOK {
		t.Fatalf("first enrolment: %d %s", w.Code, w.Body.String())
	}
	env.fresh = false
	w := do(env.r, http.MethodPost, "/security/mfa/passkeys/register/begin", nil)
	if w.Code != http.StatusForbidden || decode(t, w).Code != errcode.NumStepUpRequiredNum {
		t.Fatalf("second enrolment without step-up: %d %s", w.Code, w.Body.String())
	}
	// A lookup failure refuses.
	env.hasMFA = func(context.Context, int64) (bool, error) { return false, context.DeadlineExceeded }
	if w := do(env.r, http.MethodPost, "/security/mfa/passkeys/register/begin", nil); w.Code != http.StatusInternalServerError {
		t.Fatalf("mfa lookup error: %d", w.Code)
	}
}

func TestSelfListRenameDelete(t *testing.T) {
	env := newSelfEnv(t, userA, "sid-a")
	ev := newEvents(env.bus, event.MFAUpdated, event.MFADisabled)
	env.registerHTTP(t, nil)
	w := do(env.r, http.MethodGet, "/security/mfa/passkeys", nil)
	if w.Code != http.StatusOK {
		t.Fatal(w.Body.String())
	}
	if strings.Contains(w.Body.String(), "public_key") {
		t.Fatalf("list leaks key: %s", w.Body.String())
	}
	var lr ListResponse
	_ = json.Unmarshal(decode(t, w).Data, &lr)
	if !lr.Available || lr.Limit != MaxPerUser || len(lr.Items) != 1 {
		t.Fatalf("list = %+v", lr)
	}
	id := strconv.FormatInt(lr.Items[0].ID, 10)

	if w := do(env.r, http.MethodPatch, "/security/mfa/passkeys/"+id, map[string]string{"name": "Phone"}); w.Code != http.StatusOK {
		t.Fatalf("rename: %d %s", w.Code, w.Body.String())
	}
	if got := ev.next(t); got.Type != event.MFAUpdated || payload(got)["name"] != "Phone" {
		t.Fatalf("rename audit = %v", got)
	}

	// Delete needs a fresh step-up, always.
	env.fresh = false
	w = do(env.r, http.MethodDelete, "/security/mfa/passkeys/"+id, nil)
	if w.Code != http.StatusForbidden || decode(t, w).Code != errcode.NumStepUpRequiredNum {
		t.Fatalf("delete without step-up: %d %s", w.Code, w.Body.String())
	}
	ev.none(t)
	env.fresh = true
	if w := do(env.r, http.MethodDelete, "/security/mfa/passkeys/"+id, nil); w.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", w.Code, w.Body.String())
	}
	if got := ev.next(t); got.Type != event.MFADisabled || payload(got)["user_id"] != userA {
		t.Fatalf("delete audit = %v", got)
	}
	if w := do(env.r, http.MethodDelete, "/security/mfa/passkeys/"+id, nil); w.Code != http.StatusNotFound {
		t.Fatalf("second delete: %d", w.Code)
	}
}

func TestSelfFinishBodyBounded(t *testing.T) {
	env := newSelfEnv(t, userA, "sid-a")
	big := `{"ceremony":"x","credential":"` + strings.Repeat("a", FinishBodyLimit) + `"}`
	w := do(env.r, http.MethodPost, "/security/mfa/passkeys/register/finish", big)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized finish: %d", w.Code)
	}
}

func adminRouter(t *testing.T, f *fixture, bus *event.Bus, caller int64, p permBindings) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Request = c.Request.WithContext(f.ctx)
		c.Set(authn.CtxUserID, caller)
		c.Set(authn.CtxTenantID, testTenant)
		c.Set(authz.CtxAuthzKey, authz.NewService(p, nil))
		c.Next()
	})
	NewAdminHandler(f.svc, bus, nil).Register(r.Group(""))
	return r
}

func TestAdminDeleteNeedsPermissionAndAudits(t *testing.T) {
	f := newFixture(t)
	_, v := f.register(userA, bindA)
	bus := event.NewBus(nil)
	ev := newEvents(bus, event.MFADisabled)
	const admin = int64(7)
	path := "/users/" + strconv.FormatInt(userA, 10) + "/passkeys/" + strconv.FormatInt(v.ID, 10)

	// user.read alone can list but not delete.
	r := adminRouter(t, f, bus, admin, permBindings{admin: perms("user.read"), userA: perms()})
	if w := do(r, http.MethodGet, "/users/"+strconv.FormatInt(userA, 10)+"/passkeys", nil); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "public_key") {
		t.Fatalf("admin list: %d %s", w.Code, w.Body.String())
	}
	if w := do(r, http.MethodDelete, path, nil); w.Code != http.StatusForbidden {
		t.Fatalf("delete without user.mfa.manage: %d", w.Code)
	}
	ev.none(t)
	if n, _ := f.repo.CountByUser(f.ctx, userA); n != 1 {
		t.Fatal("passkey deleted without permission")
	}
	if w := do(adminRouter(t, f, bus, admin, permBindings{admin: perms()}), http.MethodGet, "/users/1001/passkeys", nil); w.Code != http.StatusForbidden {
		t.Fatalf("list without user.read: %d", w.Code)
	}

	// A user.mfa.manage holder cannot strip a super admin's passkey.
	r = adminRouter(t, f, bus, admin, permBindings{admin: perms("user.mfa.manage"), userA: perms("*")})
	if w := do(r, http.MethodDelete, path, nil); w.Code != http.StatusForbidden {
		t.Fatalf("delete super admin's passkey: %d", w.Code)
	}
	ev.none(t)

	r = adminRouter(t, f, bus, admin, permBindings{admin: perms("user.mfa.manage"), userA: perms()})
	if w := do(r, http.MethodDelete, path, nil); w.Code != http.StatusOK {
		t.Fatalf("admin delete: %d %s", w.Code, w.Body.String())
	}
	got := ev.next(t)
	if payload(got)["user_id"] != userA || payload(got)["actor_id"] != admin || payload(got)["type"] != TypeWebAuthn {
		t.Fatalf("admin delete audit = %v", got.Payload)
	}
	if n, _ := f.repo.CountByUser(f.ctx, userA); n != 0 {
		t.Fatal("passkey not deleted")
	}
	if len(f.removed) != 1 {
		t.Fatal("last-factor hook not run on admin delete")
	}
}

// The step-up demand is re-checked at finish: a window that lapsed after
// begin must not let the second passkey in.
func TestSelfRegisterFinishRechecksStepUp(t *testing.T) {
	env := newSelfEnv(t, userA, "sid-a")
	if _, w := env.registerHTTP(t, nil); w.Code != http.StatusOK {
		t.Fatalf("first enrolment: %d %s", w.Code, w.Body.String())
	}
	env.fresh = true
	w := do(env.r, http.MethodPost, "/security/mfa/passkeys/register/begin", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("begin inside the window: %d %s", w.Code, w.Body.String())
	}
	var b struct {
		Ceremony string          `json:"ceremony"`
		Options  json.RawMessage `json:"options"`
	}
	_ = json.Unmarshal(decode(t, w).Data, &b)
	env.fresh = false
	a := newVAuthenticator(t, testRPID, testPortalOrigin)
	w = do(env.r, http.MethodPost, "/security/mfa/passkeys/register/finish",
		map[string]any{"ceremony": b.Ceremony, "credential": json.RawMessage(a.create(b.Options))})
	if w.Code != http.StatusForbidden || decode(t, w).Code != errcode.NumStepUpRequiredNum {
		t.Fatalf("finish after the window lapsed: %d %s", w.Code, w.Body.String())
	}
	if n, _ := env.f.repo.CountByUser(env.f.ctx, userA); n != 1 {
		t.Fatalf("%d passkeys stored, want 1", n)
	}
}

// Aimed at the caller's own passkey, the admin route asks for the self-service
// step-up; with none wired, or no known caller, it refuses.
func TestAdminDeleteOfOwnPasskeyNeedsStepUp(t *testing.T) {
	f := newFixture(t)
	_, v := f.register(userA, bindA)
	path := "/users/" + strconv.FormatInt(userA, 10) + "/passkeys/" + strconv.FormatInt(v.ID, 10)
	p := permBindings{userA: perms("*")}
	bus := event.NewBus(nil)
	w := do(adminRouter(t, f, bus, userA, p), http.MethodDelete, path, nil)
	if w.Code != http.StatusForbidden || decode(t, w).Code != errcode.NumStepUpRequiredNum {
		t.Fatalf("no check wired: %d %s", w.Code, w.Body.String())
	}
	if w := do(adminRouter(t, f, bus, 0, p), http.MethodDelete, path, nil); w.Code == http.StatusOK {
		t.Fatalf("unknown caller: %d %s", w.Code, w.Body.String())
	}
	if n, _ := f.repo.CountByUser(f.ctx, userA); n != 1 {
		t.Fatal("passkey deleted")
	}
}

// Once the row is gone the delete is a success and is audited, whatever becomes
// of the cleanup after it, which gets a second try.
func TestDeleteIsAuditedWhenTheCleanupFails(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fails int
		done  bool
	}{{"first try fails", 1, true}, {"every try fails", 100, false}} {
		t.Run(tc.name, func(t *testing.T) {
			env := newSelfEnv(t, userA, "sid-a")
			_, v := env.f.register(userA, bindA)
			calls, done := 0, false
			env.f.svc.afterLastRemoved = func(ctx context.Context, _ int64) error {
				if calls++; calls <= tc.fails {
					return errors.New("db blip")
				}
				done = true
				return ctx.Err()
			}
			ev := newEvents(env.bus, event.MFADisabled)
			w := do(env.r, http.MethodDelete, "/security/mfa/passkeys/"+strconv.FormatInt(v.ID, 10), nil)
			if w.Code != http.StatusOK {
				t.Fatalf("delete: %d %s", w.Code, w.Body.String())
			}
			if got := payload(ev.next(t)); got["passkey_id"] != v.ID && got["passkey_id"] != strconv.FormatInt(v.ID, 10) {
				t.Fatalf("audit payload = %v", got)
			}
			if n, _ := env.f.repo.CountByUser(env.f.ctx, userA); n != 0 || done != tc.done || calls != cleanupAttempts {
				t.Fatalf("%d passkeys left, cleanup done %v after %d tries", n, done, calls)
			}
		})
	}
}

// A client that hung up does not stop the cleanup, which has a short deadline of
// its own: it runs before the delete is answered.
func TestDeleteCleanupOutlivesTheRequest(t *testing.T) {
	f := newFixture(t)
	calls := 0
	f.svc.afterLastRemoved = func(ctx context.Context, _ int64) error {
		calls++
		if at, ok := ctx.Deadline(); !ok || time.Until(at) > 10*time.Second {
			t.Errorf("cleanup deadline = %v %v, want a few seconds", at, ok)
		}
		return nil
	}
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	f.svc.cleanUpAfterDelete(ctx, userA)
	if calls != 1 {
		t.Fatal("cleanup dropped with the request")
	}
}

// brokenRepo fails the count behind the cleanup, or loses the delete to another
// request that removed the row between the read and the write.
type brokenRepo struct {
	Repository
	countErr error
	lost     bool
}

func (r brokenRepo) CountByUser(ctx context.Context, userID int64) (int64, error) {
	if r.countErr != nil {
		return 0, r.countErr
	}
	return r.Repository.CountByUser(ctx, userID)
}

func (r brokenRepo) Delete(ctx context.Context, userID, id int64) (bool, error) {
	ok, err := r.Repository.Delete(ctx, userID, id)
	return ok && !r.lost, err
}

// Not knowing how many passkeys are left is not "none": the backup codes stay.
func TestDeleteCleanupNeedsTheCount(t *testing.T) {
	f := newFixture(t)
	_, v := f.register(userA, bindA)
	f.register(userA, bindA)
	f.svc.repo = brokenRepo{Repository: f.repo, countErr: errors.New("db down")}
	if _, err := f.svc.Delete(f.ctx, userA, v.ID); err != nil {
		t.Fatal(err)
	}
	if len(f.removed) != 0 {
		t.Fatal("cleaned up without knowing whether a passkey is left")
	}
}

// Of two deletes of one passkey only the one that removed the row is audited.
func TestLostDeleteIsNotAudited(t *testing.T) {
	env := newSelfEnv(t, userA, "sid-a")
	_, v := env.f.register(userA, bindA)
	env.f.svc.repo = brokenRepo{Repository: env.f.repo, lost: true}
	ev := newEvents(env.bus, event.MFADisabled)
	w := do(env.r, http.MethodDelete, "/security/mfa/passkeys/"+strconv.FormatInt(v.ID, 10), nil)
	if w.Code != http.StatusNotFound {
		t.Fatalf("lost delete: %d %s", w.Code, w.Body.String())
	}
	ev.none(t)
	if len(env.f.removed) != 0 {
		t.Fatal("the loser ran the cleanup")
	}
}
