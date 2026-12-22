package externalidp

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"gorm.io/datatypes"

	"github.com/imkerbos/mxid/pkg/session"
)

// When the IdP's own login page fails, the browser never comes back: no
// callback runs, so nothing on our side knows the login died and the user is
// left on someone else's error page (Lark served a bare 502 from its accounts
// host). The marker cookie is the only trace — set when we hand the browser
// over, cleared the moment it returns. A leftover therefore means exactly
// "left and never came back", which is what the login page explains.
func TestExtPendingCookie_SetOnStart_ClearedOnCallback(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	mgr := session.NewManager(rdb, 30*time.Minute, 24*time.Hour)

	const (
		idpID    = int64(558)
		tenantID = int64(42)
	)
	idp := &ExternalIDP{ID: idpID, TenantID: tenantID, Type: "flowtest", Code: "p1", Status: 1, AutoCreate: true, Config: datatypes.JSON("{}")}
	identity := ExternalIdentity{ProviderType: "flowtest", ProviderID: "p1", ExternalID: "ext-1", Username: "alice"}
	svc := flowService(t, rdb, idp, identity)

	h := NewPortalHandler(PortalHandlerOpts{
		Svc:        svc,
		Resolver:   &flowResolver{userID: 4242},
		SessionMgr: mgr,
		TenantID:   tenantID,
		PortalURL:  "http://portal.test",
	})

	r := gin.New()
	r.GET("/start/:code", h.start)
	r.GET("/callback", h.callback)

	find := func(rec *httptest.ResponseRecorder) *http.Cookie {
		for _, ck := range rec.Result().Cookies() {
			if ck.Name == extPendingCookie {
				return ck
			}
		}
		return nil
	}

	// Handing the browser to the provider marks it.
	startRec := httptest.NewRecorder()
	r.ServeHTTP(startRec, httptest.NewRequest(http.MethodGet, "/start/p1", nil))
	if startRec.Code != http.StatusFound {
		t.Fatalf("start: want 302, got %d", startRec.Code)
	}
	ck := find(startRec)
	if ck == nil {
		t.Fatalf("start did not set the pending marker (Location=%s) — a dead-end login would be invisible",
			startRec.Header().Get("Location"))
	}
	if ck.Value != "p1" || ck.MaxAge <= 0 {
		t.Fatalf("marker = %q maxAge=%d, want the idp code and a positive TTL", ck.Value, ck.MaxAge)
	}

	// Coming back clears it, whatever the outcome — here a bogus state, i.e.
	// the failure path.
	cbRec := httptest.NewRecorder()
	r.ServeHTTP(cbRec, httptest.NewRequest(http.MethodGet, "/callback?state=bogus&code=x", nil))
	ck = find(cbRec)
	if ck == nil {
		t.Fatal("callback did not clear the pending marker — the login page would warn after a completed trip")
	}
	if ck.MaxAge >= 0 || ck.Value != "" {
		t.Fatalf("marker not expired: value=%q maxAge=%d", ck.Value, ck.MaxAge)
	}
}
