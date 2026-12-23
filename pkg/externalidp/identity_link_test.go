package externalidp

// The link flow turns "an IdP says this identity's email matches account N"
// into a binding on account N. Everything that makes that safe is a property
// of the ORDER of operations and of where the account id comes from, neither
// of which is visible by reading the handler top to bottom — hence this suite.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"gorm.io/datatypes"

	"github.com/imkerbos/mxid/pkg/ee/registry"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/mfaerr"
	"github.com/imkerbos/mxid/pkg/session"
)

// linkResolver answers every login with "this matched an existing account",
// which is what the user-domain resolver does during a provider migration.
type linkResolver struct {
	candidate int64
}

func (r *linkResolver) Resolve(_ context.Context, _ *ResolverInput) (int64, string, error) {
	return 0, "", &registry.ExternalLinkRequired{
		UserID:   r.candidate,
		Username: "kerberos",
		Email:    "kerberos@example.com",
	}
}

type linkHarness struct {
	r        *gin.Engine
	svc      *Service
	token    string
	browser  []*http.Cookie // what the callback left in the browser
	binds    []*registry.BindIdentityInput
	totpUser int64
	totpCode string
}

func newLinkHarness(t *testing.T, candidate int64, totpErr error) *linkHarness {
	t.Helper()
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	mgr := session.NewManager(rdb, 30*time.Minute, 24*time.Hour)

	const (
		idpID    = int64(555)
		tenantID = int64(42)
	)
	idp := &ExternalIDP{ID: idpID, TenantID: tenantID, Type: "flowtest", Code: "p1", AutoCreate: true, Config: datatypes.JSON("{}")}
	identity := ExternalIdentity{ProviderType: "flowtest", ProviderID: "p1", ExternalID: "ext-teams-1", Username: "kerberos@contoso.onmicrosoft.com"}
	svc := flowService(t, rdb, idp, identity)

	h := &linkHarness{svc: svc}
	ph := NewPortalHandler(PortalHandlerOpts{
		Svc:        svc,
		Resolver:   &linkResolver{candidate: candidate},
		SessionMgr: mgr,
		TenantID:   tenantID,
		PortalURL:  "http://portal.test",
		VerifyStepUpTOTP: func(_ context.Context, userID int64, _, code string) error {
			h.totpUser, h.totpCode = userID, code
			if totpErr != nil {
				return totpErr
			}
			if code != "123456" {
				return errTestBadCode
			}
			return nil
		},
		BindIdentity: func(_ context.Context, in *registry.BindIdentityInput) error {
			h.binds = append(h.binds, in)
			return nil
		},
	})

	state := seedState(t, rdb, idpID, tenantID, "/apps")
	r := gin.New()
	r.GET("/callback", ph.callback)
	r.GET("/link/preview", ph.linkPreview)
	r.POST("/link/verify", ph.linkVerify)
	h.r = r

	w := httptest.NewRecorder()
	r.ServeHTTP(w, ownBrowser(httptest.NewRequest(http.MethodGet, "/callback?state="+state+"&code=authcode", nil), state))
	if w.Code != http.StatusFound {
		t.Fatalf("callback: want 302, got %d (body=%s)", w.Code, w.Body.String())
	}
	loc := w.Header().Get("Location")
	h.token = extractQuery(loc, "ext_link")
	if h.token == "" {
		t.Fatalf("no ext_link token in redirect: %s", loc)
	}
	h.browser = w.Result().Cookies()
	// No session may exist yet — the proof has not happened.
	for _, ck := range w.Result().Cookies() {
		if ck.Name == extPendingCookie || ck.Name == pendingLinkCookie {
			continue
		}
		if ck.Value != "" {
			t.Fatalf("cookie %q set before the link was proven", ck.Name)
		}
	}
	// And no binding either.
	if len(h.binds) != 0 {
		t.Fatalf("binding written at park time (%d) — nothing may be bound before the TOTP check", len(h.binds))
	}
	return h
}

func (h *linkHarness) postVerify(body map[string]string) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/link/verify", strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	addCookies(req, h.browser)
	rec := httptest.NewRecorder()
	h.r.ServeHTTP(rec, req)
	return rec
}

// The happy path, and the two orderings that make it safe: the binding is
// written only after the code verifies, and the account it binds to is the
// parked candidate.
func TestIdentityLink_BindsOnlyAfterTOTP(t *testing.T) {
	const candidate = int64(4242)
	h := newLinkHarness(t, candidate, nil)

	// Wrong code: no binding, no session, token survives for a retry.
	if rec := h.postVerify(map[string]string{"token": h.token, "code": "000000"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("wrong code: want 400, got %d", rec.Code)
	}
	if len(h.binds) != 0 {
		t.Fatalf("binding written on a FAILED verify — the TOTP check is the authorization")
	}
	if _, err := h.svc.PeekPendingLink(context.Background(), h.token); err != nil {
		t.Fatal("token consumed on failed verify — a mistyped code must be retryable")
	}

	// Right code: binds the parked candidate, mints a session, consumes token.
	rec := h.postVerify(map[string]string{"token": h.token, "code": "123456"})
	if rec.Code != http.StatusOK {
		t.Fatalf("verify: want 200, got %d (body=%s)", rec.Code, rec.Body.String())
	}
	if h.totpUser != candidate {
		t.Fatalf("TOTP verified against user %d, want the parked candidate %d", h.totpUser, candidate)
	}
	if len(h.binds) != 1 {
		t.Fatalf("bindings = %d, want 1", len(h.binds))
	}
	if h.binds[0].UserID != candidate {
		t.Fatalf("bound to user %d, want %d", h.binds[0].UserID, candidate)
	}
	if h.binds[0].ExternalID != "ext-teams-1" {
		t.Fatalf("bound external id %q, want the one just authenticated", h.binds[0].ExternalID)
	}
	// Audited as a login-time link, not as a portal self-service bind. An
	// operator reading the audit trail has to be able to tell which trust path
	// produced a binding: a signed-in person adding a provider, or an
	// unauthenticated caller who proved ownership with a code.
	if !h.binds[0].LinkedAtLogin {
		t.Fatal("LinkedAtLogin false — the link path would audit as an ordinary bind")
	}
	if !hasSessionCookie(rec) {
		t.Fatal("no session cookie after a proven link")
	}
	if _, err := h.svc.PeekPendingLink(context.Background(), h.token); err == nil {
		t.Fatal("token NOT consumed after success — one proof must buy exactly one binding")
	}
}

// A second verify with the same token must not produce a second binding. The
// token is the bearer of a one-time proof; replaying it is the cheapest attack
// on this flow.
func TestIdentityLink_TokenIsSingleUse(t *testing.T) {
	h := newLinkHarness(t, 4242, nil)
	if rec := h.postVerify(map[string]string{"token": h.token, "code": "123456"}); rec.Code != http.StatusOK {
		t.Fatalf("first verify: want 200, got %d", rec.Code)
	}
	if rec := h.postVerify(map[string]string{"token": h.token, "code": "123456"}); rec.Code == http.StatusOK {
		t.Fatal("replayed token accepted")
	}
	if len(h.binds) != 1 {
		t.Fatalf("bindings = %d, want 1 — a replayed token bound again", len(h.binds))
	}
}

// The account id must come from the parked entry. A request that names a
// different account must change nothing — this is the field that would turn
// the flow into "bind my identity onto anyone I can name".
func TestIdentityLink_RequestCannotChooseTheAccount(t *testing.T) {
	const candidate = int64(4242)
	h := newLinkHarness(t, candidate, nil)

	rec := h.postVerify(map[string]string{
		"token":   h.token,
		"code":    "123456",
		"user_id": "1", // the built-in admin, if it were ever honoured
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("verify: want 200, got %d", rec.Code)
	}
	if h.totpUser != candidate || h.binds[0].UserID != candidate {
		t.Fatalf("verified %d / bound %d, want %d for both — a request field reached the account id",
			h.totpUser, h.binds[0].UserID, candidate)
	}
}

// An expired or unknown token cannot bind anything.
func TestIdentityLink_UnknownTokenBindsNothing(t *testing.T) {
	h := newLinkHarness(t, 4242, nil)
	if rec := h.postVerify(map[string]string{"token": "not-a-real-token", "code": "123456"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown token: want 400, got %d", rec.Code)
	}
	if len(h.binds) != 0 {
		t.Fatalf("bindings = %d, want 0", len(h.binds))
	}
}

// A candidate with no enrolled factor is a dead end, not a server fault. It
// must answer with the advice (ask an administrator) rather than the 500 that
// respondMFAError gives ErrNotConfigured on the MFA-challenge path, where the
// same sentinel really does mean "verifier missing".
func TestIdentityLink_CandidateWithoutFactorGetsAdviceNot500(t *testing.T) {
	h := newLinkHarness(t, 4242, mfaerr.ErrNotConfigured)

	rec := h.postVerify(map[string]string{"token": h.token, "code": "123456"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("want 403, got %d (body=%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), strconv.Itoa(errcode.NumLinkNeedsMFAFactor)) {
		t.Fatalf("response does not carry NumLinkNeedsMFAFactor, so the SPA cannot localize it: %s", rec.Body.String())
	}
	if len(h.binds) != 0 {
		t.Fatalf("bindings = %d, want 0", len(h.binds))
	}
}

// The preview must hand back hints, not values: it is reachable by anyone
// holding a token, and a full address there is a membership oracle.
func TestIdentityLink_PreviewMasksIdentifiers(t *testing.T) {
	h := newLinkHarness(t, 4242, nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/link/preview?token="+h.token, nil)
	addCookies(req, h.browser)
	h.r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("preview: want 200, got %d (body=%s)", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	// The username is the match key, so it is the value most worth masking.
	for _, leak := range []string{"kerberos@example.com", "kerberos"} {
		if strings.Contains(body, leak) {
			t.Fatalf("preview leaked %q: %s", leak, body)
		}
	}
	if !strings.Contains(body, "*") {
		t.Fatalf("preview carries no mask at all: %s", body)
	}
}

// Without a TOTP verifier there is no way to prove ownership. Binding anyway
// would be the vulnerability the flow exists to avoid, so the callback must
// refuse rather than fall through to a link or to auto-create.
func TestIdentityLink_NoVerifierRefusesInsteadOfBinding(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	mgr := session.NewManager(rdb, 30*time.Minute, 24*time.Hour)

	const (
		idpID    = int64(555)
		tenantID = int64(42)
	)
	idp := &ExternalIDP{ID: idpID, TenantID: tenantID, Type: "flowtest", Code: "p1", AutoCreate: true, Config: datatypes.JSON("{}")}
	identity := ExternalIdentity{ProviderType: "flowtest", ProviderID: "p1", ExternalID: "ext-teams-1", Username: "kerberos@contoso.onmicrosoft.com"}
	svc := flowService(t, rdb, idp, identity)

	var binds int
	ph := NewPortalHandler(PortalHandlerOpts{
		Svc:        svc,
		Resolver:   &linkResolver{candidate: 4242},
		SessionMgr: mgr,
		TenantID:   tenantID,
		PortalURL:  "http://portal.test",
		// VerifyStepUpTOTP deliberately nil.
		BindIdentity: func(context.Context, *registry.BindIdentityInput) error { binds++; return nil },
	})

	state := seedState(t, rdb, idpID, tenantID, "/apps")
	r := gin.New()
	r.GET("/callback", ph.callback)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, ownBrowser(httptest.NewRequest(http.MethodGet, "/callback?state="+state+"&code=authcode", nil), state))

	loc := w.Header().Get("Location")
	if strings.Contains(loc, "ext_link=") {
		t.Fatalf("parked a link with no verifier wired: %s", loc)
	}
	if !strings.Contains(loc, "link_unconfigured") {
		t.Fatalf("expected a link_unconfigured refusal, got %s", loc)
	}
	if binds != 0 {
		t.Fatalf("bindings = %d, want 0", binds)
	}
}

// The domain is masked whole, dots and TLD included. Everyone here shares one
// corporate domain, so the local part is what makes a hint recognisable to its
// owner, and preserving the domain's shape would only narrow it for someone
// else.
func TestMaskEmail(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"kerberos@example.com", "k******s@e*********m"},
		// Three characters or fewer are replaced wholesale: keeping both ends
		// of a short value leaves almost nothing masked. Longer parts keep
		// their first and last rune, domain included — a domain is shared by
		// everyone here, so its shape identifies nobody.
		{"ab@cd.e", "**@c**e"},
		{"", ""},
	} {
		if got := maskEmail(tc.in); got != tc.want {
			t.Fatalf("maskEmail(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
