package user

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/pkg/authz"
	"github.com/imkerbos/mxid/pkg/event"
)

// Deleting a factor the user does not hold is a 404, not a 500, and the
// refusals that depend on the caller come first: a caller who may not delete it
// gets the same 403 whether it exists or not.
func TestDeleteMissingMFA(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const (
		seeded    int64 = 1 // holds totp and sms
		noFactors int64 = 91
		reader    int64 = 13 // lacks user.mfa.manage
	)
	repo, db := newPwdMFARepo(t)
	seedUser(t, db)
	seedTOTPWithCodes(t, db)
	now := time.Now().UTC()
	for id, name := range map[int64]string{
		noFactors: "plain", callerSuperAdmin: "root", targetSuperAdmin: "root2", callerUserManager: "desk",
	} {
		if err := db.Create(&User{ID: id, TenantID: 1, Username: name, PasswordHash: "x", CreatedAt: now, UpdatedAt: now}).Error; err != nil {
			t.Fatal(err)
		}
	}
	bus := event.NewBus(nil)
	published := make(chan event.Event, 8)
	bus.Subscribe(event.UserUpdated, func(_ context.Context, ev event.Event) { published <- ev })
	perms := guardFixture()
	perms[reader] = permSet("user.read")

	del := func(caller, target int64, typ string, fresh bool) *httptest.ResponseRecorder {
		h := NewHandler(&Service{repo: repo, eventBus: bus})
		h.SetSelfStepUpFresh(func(*gin.Context) bool { return fresh })
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set(authn.CtxUserID, caller)
			c.Set(authz.CtxAuthzKey, authz.NewService(targetBindings{byUser: perms}, nil))
		})
		h.RegisterRoutes(r.Group(""))
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/users/"+itoa(target)+"/mfa/"+typ, nil))
		return w
	}

	for _, tc := range []struct {
		name           string
		caller, target int64
		typ            string
		fresh          bool
		status         int
		code           string
	}{
		{"missing totp", callerUserManager, noFactors, "totp", false, http.StatusNotFound, "40401"},
		{"missing sms", callerUserManager, noFactors, "sms", false, http.StatusNotFound, "40401"},
		{"own missing totp, stepped up", callerSuperAdmin, callerSuperAdmin, "totp", true, http.StatusNotFound, "40401"},
		{"own missing totp, not stepped up", callerSuperAdmin, callerSuperAdmin, "totp", false, http.StatusForbidden, "40330"},
		{"missing totp, no permission", reader, noFactors, "totp", true, http.StatusForbidden, ""},
		{"missing totp, target out of reach", callerUserManager, targetSuperAdmin, "totp", true, http.StatusForbidden, ""},
	} {
		w := del(tc.caller, tc.target, tc.typ, tc.fresh)
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.code) {
			t.Errorf("%s: %d %s, want %d %s", tc.name, w.Code, w.Body.String(), tc.status, tc.code)
		}
	}
	// Handlers run on goroutines, so give a wrong publish time to land.
	select {
	case ev := <-published:
		t.Fatalf("audit event with nothing deleted: %+v", ev)
	case <-time.After(50 * time.Millisecond):
	}

	if w := del(callerUserManager, seeded, "totp", false); w.Code != http.StatusOK {
		t.Fatalf("real delete: %d %s", w.Code, w.Body.String())
	}
	select {
	case ev := <-published:
		if p := ev.Payload.(map[string]any); p["action"] != "mfa_removed" || p["user_id"] != seeded {
			t.Fatalf("event %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a real delete published nothing")
	}
	if w := del(callerUserManager, seeded, "totp", false); w.Code != http.StatusNotFound {
		t.Fatalf("second delete: %d %s", w.Code, w.Body.String())
	}
}
