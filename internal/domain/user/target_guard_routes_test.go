package user

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/pkg/authz"
)

// allUserPerms passes every route-level Require in this package without making
// the caller a super admin.
func allUserPerms() map[string]struct{} {
	return permSet("user.read", "user.create", "user.update", "user.delete", "user.restore",
		"user.lock", "user.unlock", "user.reset_password", "user.identity.manage",
		"user.mfa.manage", "user.login_history.read")
}

// Every write on /users/:id must look at the target. The routes are taken from
// RegisterRoutes, so one added without the check fails here by itself.
func TestEveryUserWriteRoute_RefusesAStrongerTarget(t *testing.T) {
	gin.SetMode(gin.TestMode)
	binds := targetBindings{byUser: map[int64]map[string]struct{}{
		callerUserManager: allUserPerms(),
		targetSuperAdmin:  permSet("*"),
	}}
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set(authn.CtxUserID, callerUserManager)
		c.Set(authz.CtxAuthzKey, authz.NewService(binds, nil))
	})
	NewHandler(nil).RegisterRoutes(r.Group(""))

	params := strings.NewReplacer(":id", itoa(targetSuperAdmin), ":iid", "7", ":type", "totp")
	checked := 0
	for _, rt := range r.Routes() {
		if rt.Method == http.MethodGet || !strings.HasPrefix(rt.Path, "/users/:id") {
			continue
		}
		checked++
		// The refusal has to come from the target check, not from Require.
		w, reached := do(t, r, rt.Method, params.Replace(rt.Path), `{}`)
		if reached || w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "40301") ||
			!strings.Contains(w.Body.String(), "super admin") {
			t.Errorf("%s %s on a super admin: reached service=%v, %d %s", rt.Method, rt.Path, reached, w.Code, w.Body.String())
		}
	}
	if checked < 12 {
		t.Fatalf("only %d write routes found; the route walk is not seeing them", checked)
	}
}

var newlyGuarded = map[string]func(*testing.T, *gin.Engine, int64) (*httptest.ResponseRecorder, bool){
	"restore user": restoreUser, "update detail": updateDetail,
	"unbind identity": unbindIdentity, "restore identity": restoreIdentity,
}

func TestNewlyGuarded_FailClosed(t *testing.T) {
	for name, call := range newlyGuarded {
		for what, tc := range map[string]struct {
			caller int64
			binds  *targetBindings
		}{
			"no engine":    {callerUserManager, nil},
			"no identity":  {0, &targetBindings{byUser: guardFixture()}},
			"lookup error": {callerUserManager, &targetBindings{err: context.DeadlineExceeded}},
		} {
			w, reached := call(t, guardRouter(t, NewHandler(nil), tc.caller, tc.binds), targetPlainUser)
			if reached || w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "40301") {
				t.Errorf("%s, %s: reached=%v %d %s", name, what, reached, w.Code, w.Body.String())
			}
		}
	}
}

func TestUpdateOwnDetail_StillAllowed(t *testing.T) {
	binds := &targetBindings{byUser: guardFixture()}
	if w, reached := updateDetail(t, guardRouter(t, NewHandler(nil), callerUserManager, binds), callerUserManager); !reached {
		t.Fatalf("own detail was stopped: %d %s", w.Code, w.Body.String())
	}
}

// deletedRepo knows deleted accounts only through GetAnyByID, as the real one
// does. RestoreUser going past the guard shows as a call to restore.
type deletedRepo struct {
	Repository
	users    map[int64]*User
	err      error
	restored []int64
}

func (r *deletedRepo) GetAnyByID(_ context.Context, id int64) (*User, error) {
	if r.err != nil {
		return nil, r.err
	}
	if u, ok := r.users[id]; ok {
		return u, nil
	}
	return nil, gorm.ErrRecordNotFound
}
func (r *deletedRepo) GetByUsername(context.Context, int64, string) (*User, error) {
	return nil, gorm.ErrRecordNotFound
}
func (r *deletedRepo) RestoreUser(_ context.Context, id int64) error {
	r.restored = append(r.restored, id)
	return nil
}

// The engine skips deleted accounts, so a deleted super admin resolves to no
// permissions at all. Its flag survives the delete and comes back with it.
func TestRestoreUser_DeletedSuperAdmin(t *testing.T) {
	const deletedSuper, deletedPlain, unknown int64 = 95, 96, 97
	for _, tc := range []struct {
		name     string
		caller   int64
		target   int64
		err      error
		restored bool
		code     int
	}{
		{"user manager, deleted super admin", callerUserManager, deletedSuper, nil, false, 403},
		{"user manager, flag lookup error", callerUserManager, deletedPlain, errors.New("db down"), false, 403},
		{"user manager, unknown user", callerUserManager, unknown, nil, false, 404},
		{"user manager, deleted ordinary user", callerUserManager, deletedPlain, nil, true, 200},
		{"super admin, deleted super admin", callerSuperAdmin, deletedSuper, nil, true, 200},
	} {
		repo := &deletedRepo{err: tc.err, users: map[int64]*User{
			deletedSuper: {ID: deletedSuper, TenantID: 1, Username: "root2", IsSuperAdmin: true},
			deletedPlain: {ID: deletedPlain, TenantID: 1, Username: "plain"},
		}}
		h := NewHandler(&Service{repo: repo})
		w, reached := restoreUser(t, guardRouter(t, h, tc.caller, &targetBindings{byUser: guardFixture()}), tc.target)
		if (len(repo.restored) > 0) != tc.restored {
			t.Errorf("%s: restored=%v, want %v (%d %s)", tc.name, repo.restored, tc.restored, w.Code, w.Body.String())
		}
		// The nil event bus panics after the restore; that is past the point.
		if !reached && w.Code != tc.code {
			t.Errorf("%s: got %d %s, want %d", tc.name, w.Code, w.Body.String(), tc.code)
		}
	}
}
