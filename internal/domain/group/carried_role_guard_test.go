package group

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/pkg/authz"
)

// Members inherit the roles bound to a group, so whoever could add members
// could hand out — or take — any role bound to one. The service is nil here: a
// request that gets past the guard panics, which is how "allowed" is observed.

const (
	groupPlain    = "/groups/1"
	groupWithRole = "/groups/2"
	memberManager = int64(11) // holds group.member.manage + group.rule.manage
	roleHolder    = int64(12) // additionally holds what the bound role grants
	superAdmin    = int64(13)
)

type callerPerms map[int64][]string

func (p callerPerms) EffectiveBindingsForUser(_ context.Context, _, userID int64) ([]authz.EffectiveBinding, error) {
	set := map[string]struct{}{}
	for _, c := range p[userID] {
		set[c] = struct{}{}
	}
	return []authz.EffectiveBinding{{RoleID: 1, Permissions: set, ScopeType: authz.ScopeGlobal}}, nil
}

func roleOnGroup2(_ context.Context, _ int64, ids ...int64) ([]authz.Grant, error) {
	if len(ids) == 1 && ids[0] == 2 {
		return []authz.Grant{{Permissions: []string{"user.delete"}}}, nil
	}
	return nil, nil
}

func send(t *testing.T, caller int64, lookup authz.CarriedGrants, method, path, body string) (code int, resp string, reached bool) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	h := NewHandler(nil, 1)
	h.SetCarriedGrants(lookup)
	engine := authz.NewService(callerPerms{
		memberManager: {"group.member.manage", "group.rule.manage"},
		roleHolder:    {"group.member.manage", "group.rule.manage", "user.delete"},
		superAdmin:    {"*"},
	}, nil)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("tenant_id", int64(1))
		c.Set("user_id", caller)
		c.Set(authz.CtxAuthzKey, engine)
	})
	r.POST("/groups/:id/members", h.AddMember)
	r.POST("/groups/:id/members/batch", h.BatchAddMembers)
	r.PUT("/groups/:id/rule", h.UpsertRule)
	r.POST("/groups/:id/sync", h.SyncRule)
	w := httptest.NewRecorder()
	defer func() {
		if recover() != nil {
			reached = true
		}
	}()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	return w.Code, w.Body.String(), false
}

var writes = []struct{ name, method, path, body string }{
	{"add member", http.MethodPost, "/members", `{"user_id":"11"}`},
	{"batch add", http.MethodPost, "/members/batch", `{"user_ids":["11","50"]}`},
	{"sync rule", http.MethodPost, "/sync", ""},
	{"set rule", http.MethodPut, "/rule", `{"op":"and","conditions":[{"field":"username","cmp":"eq","value":"a"}]}`},
}

func TestCarriedRole_GroupWrites(t *testing.T) {
	for _, op := range writes {
		isRule := op.name == "set rule"
		for _, tc := range []struct {
			name    string
			caller  int64
			group   string
			allowed bool
		}{
			{"member manager, group with role", memberManager, groupWithRole, false},
			{"member manager, plain group", memberManager, groupPlain, true},
			// A rule on a group that carries a role is refused to everybody.
			{"role holder, group with role", roleHolder, groupWithRole, !isRule},
			{"super admin, group with role", superAdmin, groupWithRole, !isRule},
			{"super admin, plain group", superAdmin, groupPlain, true},
		} {
			code, resp, reached := send(t, tc.caller, roleOnGroup2, op.method, tc.group+op.path, op.body)
			if reached != tc.allowed {
				t.Errorf("%s, %s: reached service=%v, want %v (%d %s)", op.name, tc.name, reached, tc.allowed, code, resp)
			}
			if !tc.allowed && (code != http.StatusForbidden || !strings.Contains(resp, "40301") || strings.Contains(resp, "user.delete")) {
				t.Errorf("%s, %s: got %d %s, want 403/40301 without the permission", op.name, tc.name, code, resp)
			}
		}
	}
}

func TestCarriedRole_GroupWritesFailClosed(t *testing.T) {
	failing := func(context.Context, int64, ...int64) ([]authz.Grant, error) { return nil, errors.New("db down") }
	for _, op := range writes {
		for name, lookup := range map[string]authz.CarriedGrants{"not wired": nil, "failing": failing} {
			if code, resp, reached := send(t, memberManager, lookup, op.method, groupPlain+op.path, op.body); reached || code != http.StatusForbidden {
				t.Errorf("%s, lookup %s: reached=%v %d %s", op.name, name, reached, code, resp)
			}
		}
	}
}
