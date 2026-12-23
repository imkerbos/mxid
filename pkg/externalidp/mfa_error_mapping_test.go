package externalidp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"gorm.io/datatypes"

	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/mfaerr"
	"github.com/imkerbos/mxid/pkg/session"
)

// Every way the federated MFA verify could fail used to render as one sentence:
// "invalid mfa code". A user whose account was rate-limited for fifteen minutes
// was told their code was wrong on every single attempt, so they kept trying —
// which is exactly the behaviour that had locked them out. The local-login path
// distinguishes these; this path must too, and with the same codes, or the SPA
// (which branches on the numeric code) shows the wrong sentence.
func TestVerifyMFA_ErrorsAreNotFlattened(t *testing.T) {
	cases := []struct {
		name     string
		verifyer error
		wantHTTP int
		wantCode int
		// wantRetryAfter demands the header a countdown needs.
		wantRetryAfter bool
	}{
		{
			// The concrete limiter error carries the remaining lock; the
			// header is what lets the portal count down instead of inviting a
			// retry that cannot succeed.
			name:           "rate limited",
			verifyer:       &stubRateLimited{retryAfter: 90 * time.Second},
			wantHTTP:       http.StatusTooManyRequests,
			wantCode:       errcode.NumTooManyAttempts,
			wantRetryAfter: true,
		},
		{
			// A bare sentinel (no duration attached) must still be a 429, just
			// without the countdown.
			name:     "rate limited without a duration",
			verifyer: mfaerr.ErrRateLimited,
			wantHTTP: http.StatusTooManyRequests,
			wantCode: errcode.NumTooManyAttempts,
		},
		{
			// A *localized* code: the SPA swaps in errors.totpCodeReused, so the
			// user reads it in their own language. A generic code here would
			// have leaked the English sentence below.
			name:     "code reused",
			verifyer: mfaerr.ErrCodeReused,
			wantHTTP: http.StatusBadRequest,
			wantCode: errcode.NumTOTPCodeReused,
		},
		{
			name:     "verifier not configured",
			verifyer: mfaerr.ErrNotConfigured,
			wantHTTP: http.StatusInternalServerError,
			wantCode: errcode.NumInternalError,
		},
		{
			// A genuinely wrong code must carry the MFA-specific code, not the
			// generic validation one: the SPA localizes 40102 and falls through
			// to the server's raw English for anything it does not know.
			//
			// The status stays 400 even though local login answers 401 — the
			// SPA's interceptor turns any 401 into a redirect to a bare /login,
			// which would drop the ?ext_mfa= token and strand the parked login.
			name:     "wrong code",
			verifyer: mfaerr.ErrVerifyFailed,
			wantHTTP: http.StatusBadRequest,
			wantCode: errcode.NumInvalidMFACode,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, svc, token := runVerifyWith(t, tc.verifyer)
			if rec.Code != tc.wantHTTP {
				t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.wantHTTP, rec.Body.String())
			}
			var body struct {
				Code int `json:"code"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode body: %v (body=%s)", err, rec.Body.String())
			}
			if body.Code != tc.wantCode {
				t.Fatalf("error code = %d, want %d", body.Code, tc.wantCode)
			}
			if tc.wantRetryAfter && rec.Header().Get("Retry-After") == "" {
				t.Fatal("a 429 must carry Retry-After so the SPA can show a countdown")
			}
			// The parked login survives every failure mode: the user retries
			// within the TTL rather than restarting the whole Lark round-trip.
			if _, err := svc.PeekPendingMFA(context.Background(), token); err != nil {
				t.Fatal("pending token consumed on a failed verify — retry impossible")
			}
		})
	}
}

// stubRateLimited stands in for the authn limiter's error, which lives in an
// internal domain package this package deliberately does not import.
type stubRateLimited struct{ retryAfter time.Duration }

func (s *stubRateLimited) Error() string                     { return mfaerr.ErrRateLimited.Error() }
func (s *stubRateLimited) Is(target error) bool              { return target == mfaerr.ErrRateLimited }
func (s *stubRateLimited) RetryAfterDuration() time.Duration { return s.retryAfter }

// runVerifyWith parks a federated login, then posts a code to the verify
// endpoint with a TOTP verifier rigged to return verifyErr.
func runVerifyWith(t *testing.T, verifyErr error) (*httptest.ResponseRecorder, *Service, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	mgr := session.NewManager(rdb, 30*time.Minute, 24*time.Hour)

	const (
		idpID    = int64(557)
		tenantID = int64(42)
		uid      = int64(7777)
	)
	idp := &ExternalIDP{ID: idpID, TenantID: tenantID, Type: "flowtest", Code: "p1", AutoCreate: true, Config: datatypes.JSON("{}")}
	identity := ExternalIdentity{ProviderType: "flowtest", ProviderID: "p1", ExternalID: "ext-1", Username: "alice"}
	svc := flowService(t, rdb, idp, identity)

	h := NewPortalHandler(PortalHandlerOpts{
		Svc:                  svc,
		Resolver:             &flowResolver{userID: uid},
		SessionMgr:           mgr,
		TenantID:             tenantID,
		PortalURL:            "http://portal.test",
		MFAChallengeRequired: func(context.Context, int64, int64) bool { return true },
		VerifyStepUpTOTP: func(context.Context, int64, string, string) error {
			return verifyErr
		},
	})

	state := seedState(t, rdb, idpID, tenantID, "/apps")
	r := gin.New()
	r.GET("/callback", h.callback)
	r.POST("/mfa/verify", h.verifyMFA)

	cb := httptest.NewRecorder()
	r.ServeHTTP(cb, ownBrowser(httptest.NewRequest(http.MethodGet, "/callback?code=x&state="+state, nil), state))
	token := extractQuery(cb.Header().Get("Location"), "ext_mfa")
	if token == "" {
		t.Fatalf("no ext_mfa token in redirect %q", cb.Header().Get("Location"))
	}

	body, _ := json.Marshal(map[string]string{"token": token, "code": "000000"})
	req := httptest.NewRequest(http.MethodPost, "/mfa/verify", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	addCookies(req, cb.Result().Cookies())
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec, svc, token
}
