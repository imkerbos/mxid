package authn

// "Remember me" must lengthen the server-side sessions, not only the cookies:
// a 7-day cookie pointing at a session the server drops at the ordinary
// absolute timeout logs the user out regardless of the box they ticked.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/pkg/session"
)

// finalizeRemember mints the SPA session the engine would have, runs
// finalizeLoginCookies, and returns the SPA and proto session lifetimes plus
// the SPA cookie's Max-Age.
func finalizeRemember(t *testing.T, h *Handler, sm *session.Manager, remember bool) (spa, proto time.Duration, cookieMaxAge int) {
	t.Helper()
	ctx := context.Background()
	spaSess, err := sm.Create(ctx, session.NamespacePortal, 42, 1, "ip", "ua", "password")
	if err != nil {
		t.Fatal(err)
	}
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/portal/auth/login", nil)
	h.finalizeLoginCookies(c, session.NamespacePortal, CookiePortal,
		&LoginResponse{UserID: 42, TenantID: 1, SessionID: spaSess.ID}, "password", remember)

	var protoID string
	for _, ck := range w.Result().Cookies() {
		switch ck.Name {
		case CookieProto:
			protoID = ck.Value
		case CookiePortal:
			cookieMaxAge = ck.MaxAge
		}
	}
	gotSPA, _ := sm.Get(ctx, session.NamespacePortal, spaSess.ID)
	gotProto, _ := sm.Get(ctx, session.NamespaceProtocol, protoID)
	if gotSPA == nil || gotProto == nil {
		t.Fatalf("sessions missing: spa=%v proto=%v", gotSPA, gotProto)
	}
	return gotSPA.ExpiresAt.Sub(gotSPA.CreatedAt), gotProto.ExpiresAt.Sub(gotProto.CreatedAt), cookieMaxAge
}

func approx(t *testing.T, what string, got, want time.Duration) {
	t.Helper()
	if d := got - want; d < -time.Minute || d > time.Minute {
		t.Fatalf("%s = %v, want ~%v", what, got, want)
	}
}

func TestFinalizeLoginCookies_RememberExtendsServerSessions(t *testing.T) {
	h, sm := newTestHandler(t, false) // absolute timeout 12h
	h.SetRememberMeProvider(func(context.Context) int { return 168 * 3600 })

	spa, proto, maxAge := finalizeRemember(t, h, sm, true)
	approx(t, "SPA session lifetime", spa, 168*time.Hour)
	approx(t, "proto session lifetime", proto, 168*time.Hour)
	if maxAge != 168*3600 {
		t.Fatalf("cookie Max-Age = %d, want %d", maxAge, 168*3600)
	}
}

func TestFinalizeLoginCookies_NoRememberKeepsAbsoluteTimeout(t *testing.T) {
	h, sm := newTestHandler(t, false)
	h.SetRememberMeProvider(func(context.Context) int { return 168 * 3600 })

	spa, proto, _ := finalizeRemember(t, h, sm, false)
	approx(t, "SPA session lifetime", spa, 12*time.Hour)
	approx(t, "proto session lifetime", proto, 12*time.Hour)
}

// A value stored before the 720h bound existed must not extend sessions past it.
func TestFinalizeLoginCookies_RememberCappedAt720h(t *testing.T) {
	h, sm := newTestHandler(t, false)
	h.SetRememberMeProvider(func(context.Context) int { return 10000 * 3600 })

	spa, proto, maxAge := finalizeRemember(t, h, sm, true)
	approx(t, "SPA session lifetime", spa, 720*time.Hour)
	approx(t, "proto session lifetime", proto, 720*time.Hour)
	if maxAge != 720*3600 {
		t.Fatalf("cookie Max-Age = %d, want %d", maxAge, 720*3600)
	}
}
