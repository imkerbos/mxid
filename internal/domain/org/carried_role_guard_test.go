package org

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/pkg/authz"
)

// Members inherit the roles bound to their org and to every org above it. Org 1
// is plain, org 2 carries a role, org 3 sits below org 2. The repository
// answers only the path lookup; anything further panics, which is how
// "allowed" is observed.
type pathRepo struct {
	Repository
	err error
}

func (r pathRepo) AncestorIDs(_ context.Context, _, orgID int64) ([]int64, error) {
	if orgID == 3 {
		return []int64{3, 2}, r.err
	}
	return []int64{orgID}, r.err
}

const (
	orgManager = int64(11) // holds org.member.add + org.update
	roleHolder = int64(12) // additionally holds what the bound role grants
	superAdmin = int64(13)
)

type callerPerms map[int64][]string

func (p callerPerms) EffectiveBindingsForUser(_ context.Context, _, userID int64) ([]authz.EffectiveBinding, error) {
	set := map[string]struct{}{}
	for _, c := range p[userID] {
		set[c] = struct{}{}
	}
	return []authz.EffectiveBinding{{RoleID: 1, Permissions: set, ScopeType: authz.ScopeGlobal}}, nil
}

func roleOnOrg2(_ context.Context, _ int64, ids ...int64) ([]authz.Grant, error) {
	if slices.Contains(ids, 2) {
		return []authz.Grant{{Permissions: []string{"user.delete"}}}, nil
	}
	return nil, nil
}

func send(t *testing.T, caller int64, repo pathRepo, lookup authz.CarriedGrants, method, path, body string) (code int, resp string, reached bool) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	h := NewHandler(&Service{repo: repo}, 1)
	h.SetCarriedGrants(lookup)
	engine := authz.NewService(callerPerms{
		orgManager: {"org.member.add", "org.update"},
		roleHolder: {"org.member.add", "org.update", "user.delete"},
		superAdmin: {"*"},
	}, nil)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("tenant_id", int64(1))
		c.Set("user_id", caller)
		c.Set(authz.CtxAuthzKey, engine)
	})
	r.POST("/orgs/:id/members", h.AddMember)
	r.PUT("/orgs/:id/move", h.Move)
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

// writes puts somebody under org `to`: directly, or by moving org 9 there.
func writes(to string) map[string][3]string {
	return map[string][3]string{
		"add member": {http.MethodPost, "/orgs/" + to + "/members", `{"user_id":"11"}`},
		"move":       {http.MethodPut, "/orgs/9/move", `{"parent_id":"` + to + `"}`},
	}
}

func TestCarriedRole_OrgWrites(t *testing.T) {
	for _, tc := range []struct {
		name    string
		caller  int64
		to      string
		allowed bool
	}{
		{"org manager, org with role", orgManager, "2", false},
		{"org manager, below an org with role", orgManager, "3", false},
		{"org manager, plain org", orgManager, "1", true},
		{"role holder, below an org with role", roleHolder, "3", true},
		{"super admin, org with role", superAdmin, "2", true},
	} {
		for name, w := range writes(tc.to) {
			code, resp, reached := send(t, tc.caller, pathRepo{}, roleOnOrg2, w[0], w[1], w[2])
			if reached != tc.allowed {
				t.Errorf("%s, %s: reached service=%v, want %v (%d %s)", name, tc.name, reached, tc.allowed, code, resp)
			}
			if !tc.allowed && (code != http.StatusForbidden || !strings.Contains(resp, "40301") || strings.Contains(resp, "user.delete")) {
				t.Errorf("%s, %s: got %d %s, want 403/40301 without the permission", name, tc.name, code, resp)
			}
		}
	}
	// Moving to the top level inherits nothing.
	if code, resp, reached := send(t, orgManager, pathRepo{}, roleOnOrg2, http.MethodPut, "/orgs/9/move", `{}`); !reached {
		t.Errorf("move to the top level was stopped: %d %s", code, resp)
	}
}

func TestCarriedRole_OrgWritesFailClosed(t *testing.T) {
	down := errors.New("db down")
	failing := func(context.Context, int64, ...int64) ([]authz.Grant, error) { return nil, down }
	for name, w := range writes("1") {
		for what, tc := range map[string]struct {
			repo   pathRepo
			lookup authz.CarriedGrants
		}{
			"lookup not wired": {pathRepo{}, nil},
			"lookup failing":   {pathRepo{}, failing},
			"path failing":     {pathRepo{err: down}, roleOnOrg2},
		} {
			if code, resp, reached := send(t, orgManager, tc.repo, tc.lookup, w[0], w[1], w[2]); reached || code != http.StatusForbidden {
				t.Errorf("%s, %s: reached=%v %d %s", name, what, reached, code, resp)
			}
		}
	}
}
