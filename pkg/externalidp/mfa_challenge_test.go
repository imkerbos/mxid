package externalidp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"gorm.io/datatypes"

	"github.com/imkerbos/mxid/pkg/session"
)

var errTestBadCode = errors.New("bad code")

func extractQuery(rawURL, key string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Query().Get(key)
}

// When MFA policy applies to a federated user who holds a factor, the callback
// must NOT issue a session — it parks the login and bounces to the portal MFA
// page (?ext_mfa=<token>). The verify endpoint then finishes the login. A wrong
// code is retryable (token retained); the right code mints the session, marks it
// step-up fresh, and consumes the token.
func TestPortalCallback_MFAChallenge_ParksAndVerifies(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	mgr := session.NewManager(rdb, 30*time.Minute, 24*time.Hour)

	const (
		idpID    = int64(555)
		tenantID = int64(42)
		uid      = int64(7777)
	)
	idp := &ExternalIDP{ID: idpID, TenantID: tenantID, Type: "flowtest", Code: "p1", AutoCreate: true, Config: datatypes.JSON("{}")}
	identity := ExternalIdentity{ProviderType: "flowtest", ProviderID: "p1", ExternalID: "ext-1", Username: "alice"}
	svc := flowService(t, rdb, idp, identity)

	var gotUserID int64
	var gotCode string
	h := NewPortalHandler(PortalHandlerOpts{
		Svc:                  svc,
		Resolver:             &flowResolver{userID: uid},
		SessionMgr:           mgr,
		TenantID:             tenantID,
		PortalURL:            "http://portal.test",
		MFAChallengeRequired: func(context.Context, int64, int64) bool { return true },
		VerifyStepUpTOTP: func(_ context.Context, userID int64, _, code string) error {
			gotUserID, gotCode = userID, code
			if code != "123456" {
				return errTestBadCode
			}
			return nil
		},
	})

	state := seedState(t, rdb, idpID, tenantID, "/apps")
	r := gin.New()
	r.GET("/callback", h.callback)
	r.POST("/mfa/verify", h.verifyMFA)

	// 1) callback parks + redirects to ?ext_mfa=, sets NO session cookie.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, ownBrowser(httptest.NewRequest(http.MethodGet, "/callback?state="+state+"&code=authcode", nil), state))
	if w.Code != http.StatusFound {
		t.Fatalf("callback: want 302, got %d (body=%s)", w.Code, w.Body.String())
	}
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "ext_mfa=") {
		t.Fatalf("expected ext_mfa challenge redirect, got %s", loc)
	}
	// Name the cookie instead of counting: the callback also clears the
	// "left for the IdP" marker, which is a legitimate Set-Cookie on this
	// response. Counting made an unrelated cookie look like a bypassed gate.
	for _, ck := range w.Result().Cookies() {
		if ck.Name == extPendingCookie || ck.Name == pendingMFACookie {
			continue
		}
		if ck.Value != "" {
			t.Fatalf("cookie %q set before MFA cleared — challenge gate bypassed", ck.Name)
		}
	}
	token := extractQuery(loc, "ext_mfa")
	if token == "" {
		t.Fatal("no ext_mfa token in redirect")
	}

	postVerify := func(code string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"token": token, "code": code})
		req := httptest.NewRequest(http.MethodPost, "/mfa/verify", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		addCookies(req, w.Result().Cookies())
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}

	// 2) wrong code → 400 carrying the MFA-specific business code, token
	// retained so the user can retry within the TTL. See respondMFAError for
	// why the status is not the 401 local login answers with.
	if rec := postVerify("000000"); rec.Code != http.StatusBadRequest {
		t.Fatalf("wrong code: want 400, got %d", rec.Code)
	}
	if _, err := svc.PeekPendingMFA(context.Background(), token); err != nil {
		t.Fatal("pending token consumed on failed verify — retry impossible")
	}

	// 3) right code → 200, session cookie set, verifier saw the parked user, token gone.
	rec := postVerify("123456")
	if rec.Code != http.StatusOK {
		t.Fatalf("verify: want 200, got %d (body=%s)", rec.Code, rec.Body.String())
	}
	if !hasSessionCookie(rec) {
		t.Fatal("no session cookie after successful MFA verify")
	}
	if gotUserID != uid || gotCode != "123456" {
		t.Fatalf("verifier got user=%d code=%q, want user=%d code=123456", gotUserID, gotCode, uid)
	}
	if _, err := svc.PeekPendingMFA(context.Background(), token); err == nil {
		t.Fatal("pending token NOT consumed after successful verify")
	}
}

// With no MFA challenge gate wired (unwired / policy off), the callback issues the
// session directly — the pre-fix behaviour must be preserved.
func TestPortalCallback_NoMFAGate_DirectSession(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	mgr := session.NewManager(rdb, 30*time.Minute, 24*time.Hour)

	const (
		idpID    = int64(556)
		tenantID = int64(42)
		uid      = int64(8888)
	)
	idp := &ExternalIDP{ID: idpID, TenantID: tenantID, Type: "flowtest", Code: "p1", AutoCreate: true, Config: datatypes.JSON("{}")}
	identity := ExternalIdentity{ProviderType: "flowtest", ProviderID: "p1", ExternalID: "ext-1", Username: "bob"}
	svc := flowService(t, rdb, idp, identity)

	h := NewPortalHandler(PortalHandlerOpts{
		Svc:        svc,
		Resolver:   &flowResolver{userID: uid},
		SessionMgr: mgr,
		TenantID:   tenantID,
		PortalURL:  "http://portal.test",
		// MFAChallengeRequired nil → gate disabled.
	})

	state := seedState(t, rdb, idpID, tenantID, "/apps")
	r := gin.New()
	r.GET("/callback", h.callback)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, ownBrowser(httptest.NewRequest(http.MethodGet, "/callback?state="+state+"&code=authcode", nil), state))
	if w.Code != http.StatusFound {
		t.Fatalf("callback: want 302, got %d", w.Code)
	}
	if strings.Contains(w.Header().Get("Location"), "ext_mfa=") {
		t.Fatal("MFA challenge triggered with no gate wired")
	}
	if len(w.Result().Cookies()) == 0 {
		t.Fatal("no session cookie — direct login did not complete")
	}
}
