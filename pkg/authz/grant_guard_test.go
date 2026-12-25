package authz

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

type fixedBindings struct {
	binds []EffectiveBinding
	err   error
}

func (f fixedBindings) EffectiveBindingsForUser(context.Context, int64, int64) ([]EffectiveBinding, error) {
	return f.binds, f.err
}

func holding(scope ScopeKind, scopeID int64, codes ...string) fixedBindings {
	set := map[string]struct{}{}
	for _, c := range codes {
		set[c] = struct{}{}
	}
	return fixedBindings{binds: []EffectiveBinding{{RoleID: 1, Permissions: set, ScopeType: scope, ScopeID: scopeID}}}
}

// ownOrgOnly covers an org by nothing but itself.
type ownOrgOnly struct{}

func (ownOrgOnly) IsAncestorOrSelf(_ context.Context, a, d int64) (bool, error) { return a == d, nil }

func guardCtx(userID int64, binds *fixedBindings) (*gin.Context, *httptest.ResponseRecorder) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
	c.Set("tenant_id", int64(1))
	c.Set("user_id", userID)
	if binds != nil {
		c.Set(CtxAuthzKey, NewService(*binds, ownOrgOnly{}))
	}
	return c, w
}

func TestCallerFrom_FailsClosed(t *testing.T) {
	ok, broken := holding(ScopeGlobal, 0, "*"), fixedBindings{err: errors.New("db down")}
	for name, tc := range map[string]struct {
		user  int64
		binds *fixedBindings
	}{"no engine": {5, nil}, "no identity": {0, &ok}, "lookup error": {5, &broken}} {
		c, _ := guardCtx(tc.user, tc.binds)
		if caller, reason := CallerFrom(c); caller != nil || reason == "" {
			t.Errorf("%s: got caller=%v reason=%q, want a refusal", name, caller, reason)
		}
	}
}

func TestGrantGap(t *testing.T) {
	for name, tc := range map[string]struct {
		binds fixedBindings
		grant Grant
		gap   string // "" = allowed, else "reason: permission"
	}{
		"super admin covers anything":   {holding(ScopeGlobal, 0, "*"), Grant{Permissions: []string{"role.delete"}}, ""},
		"holds everything":              {holding(ScopeGlobal, 0, "a", "b"), Grant{Permissions: []string{"a", "b"}}, ""},
		"holds only part":               {holding(ScopeGlobal, 0, "a"), Grant{Permissions: []string{"a", "b"}}, "cannot grant permission you do not hold: b"},
		"scoped grant inside own scope": {holding(ScopeOrg, 7, "a"), Grant{Permissions: []string{"a"}, Scope: TargetOrg(7)}, ""},
		"scoped grant elsewhere":        {holding(ScopeOrg, 7, "a"), Grant{Permissions: []string{"a"}, Scope: TargetOrg(8)}, "scope of grant exceeds your own: a"},
	} {
		c, _ := guardCtx(5, &tc.binds)
		caller, reason := CallerFrom(c)
		if reason != "" {
			t.Fatalf("%s: %s", name, reason)
		}
		got := ""
		if gap := caller.GrantGap(context.Background(), tc.grant); gap != nil {
			got = gap.Reason + ": " + gap.Permission
		}
		if got != tc.gap {
			t.Errorf("%s: got %q, want %q", name, got, tc.gap)
		}
	}
}

// The refusal must not tell a prober which permission the role would add.
func TestMayJoin_RefusalHidesThePermission(t *testing.T) {
	binds := holding(ScopeGlobal, 0, "group.member.manage")
	c, w := guardCtx(5, &binds)
	lookup := func(context.Context, int64, ...int64) ([]Grant, error) {
		return []Grant{{Permissions: []string{"group.member.manage"}}, {Permissions: []string{"role.delete"}}}, nil
	}
	if MayJoin(c, lookup, 1, "group", 3) {
		t.Fatal("joining a group with a second, broader role must be refused")
	}
	if body := w.Body.String(); w.Code != http.StatusForbidden || !strings.Contains(body, "40301") || strings.Contains(body, "role.delete") {
		t.Fatalf("got %d %s", w.Code, body)
	}
}

// failsAfter answers the first ok lookups and then errors, like a database that
// goes away in the middle of a request.
type failsAfter struct {
	fixedBindings
	ok int
}

func (f *failsAfter) EffectiveBindingsForUser(ctx context.Context, tenantID, userID int64) ([]EffectiveBinding, error) {
	if f.ok--; f.ok < 0 {
		return nil, errors.New("db down")
	}
	return f.fixedBindings.EffectiveBindingsForUser(ctx, tenantID, userID)
}

// The caller holds the permission; only the scope check errors. That must
// refuse, not count as covered.
func TestGrantGap_ScopeCheckErrorRefuses(t *testing.T) {
	c, _ := guardCtx(5, nil)
	c.Set(CtxAuthzKey, NewService(&failsAfter{holding(ScopeGlobal, 0, "a"), 1}, ownOrgOnly{}))
	caller, reason := CallerFrom(c)
	if reason != "" {
		t.Fatalf("resolving the caller must still work here: %s", reason)
	}
	if gap := caller.GrantGap(context.Background(), Grant{Permissions: []string{"a"}, Scope: TargetOrg(7)}); gap == nil {
		t.Fatal("a failing scope check was taken as covered")
	}
}

// The subject carries a role but the caller cannot be resolved.
func TestMayJoin_UnresolvedCallerRefused(t *testing.T) {
	ok, broken := holding(ScopeGlobal, 0, "*"), fixedBindings{err: errors.New("db down")}
	lookup := func(context.Context, int64, ...int64) ([]Grant, error) {
		return []Grant{{Permissions: []string{"a"}}}, nil
	}
	for name, tc := range map[string]struct {
		user  int64
		binds *fixedBindings
	}{"no engine": {5, nil}, "no identity": {0, &ok}, "lookup error": {5, &broken}} {
		c, w := guardCtx(tc.user, tc.binds)
		if MayJoin(c, lookup, 1, "group", 3) || w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "40301") {
			t.Errorf("%s: got %d %s, want refused with 403/40301", name, w.Code, w.Body.String())
		}
	}
}
