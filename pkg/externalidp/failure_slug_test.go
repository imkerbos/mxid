package externalidp

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"gorm.io/datatypes"

	"github.com/imkerbos/mxid/pkg/auditctx"
	"github.com/imkerbos/mxid/pkg/ee/registry"
)

// This file pins the property task-16's fix round exists to enforce: a
// callback-path failure reaches the browser as a STABLE SLUG, never as the
// originating error's own text. An earlier version of this handler did
// url.QueryEscape(err.Error()) at all three of finishBind's and callback's
// error returns — a wrapped database error ("create identity: %w", a driver
// message) flowed unfiltered into the redirect URL, the browser's address
// bar, its history, and server access logs.

// TestAuthFailureSlug_KnownConflictsAndGenericFallback is the fast, direct
// unit test: known registry sentinels map to their own slug, and anything
// else — including an error whose message contains something that must never
// reach a URL — collapses to the one generic slug with no trace of the
// original text.
func TestAuthFailureSlug_KnownConflictsAndGenericFallback(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"external id taken", registry.ErrExternalIDTaken, "external_id_taken"},
		{"identity already bound", registry.ErrIdentityAlreadyBound, "identity_already_bound"},
		{"external user deleted", registry.ErrExternalUserDeleted, "external_user_deleted"},
		{"wrapped conflict is still detected via errors.Is", fmt.Errorf("bind: %w", registry.ErrExternalIDTaken), "external_id_taken"},
		{
			"unrecognized wrapped database error falls back to generic",
			fmt.Errorf("create identity: %w", fmt.Errorf("pq: duplicate key value violates unique constraint %q", "uk_user_identity_external")),
			authFailureSlugGeneric,
		},
		{"plain unrelated error falls back to generic", fmt.Errorf("lookup identity: connection refused"), authFailureSlugGeneric},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := authFailureSlug(tc.err)
			if got != tc.want {
				t.Fatalf("authFailureSlug(%v) = %q, want %q", tc.err, got, tc.want)
			}
			// The real assertion: the slug must never contain any fragment of
			// the original error text, however it got here.
			if tc.err != nil && strings.Contains(strings.ToLower(got), "constraint") {
				t.Fatalf("slug %q leaks raw error text from %v", got, tc.err)
			}
		})
	}
}

// bindErrResolver implements IdentityResolver, returning a fixed error —
// standing in for the app's resolver seam refusing the login (e.g. a deleted
// account, translated to registry.ErrExternalUserDeleted by
// app/adapters_user.go's translateSeamErr).
type bindErrResolver struct{ err error }

func (r bindErrResolver) Resolve(context.Context, *ResolverInput) (int64, string, error) {
	return 0, "", r.err
}

// TestPortalCallback_Login_ExternalUserDeleted_UsesStableSlug covers the
// ordinary (non-bind) login path's error branch: the resolver seam refusing
// with the translated ErrExternalUserDeleted sentinel must produce the named
// slug, not the sentinel's own message text.
func TestPortalCallback_Login_ExternalUserDeleted_UsesStableSlug(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	const (
		idpID    = int64(900)
		tenantID = int64(42)
	)
	idp := &ExternalIDP{ID: idpID, TenantID: tenantID, Type: "flowtest", Code: "p1", Config: datatypes.JSON("{}")}
	identity := ExternalIdentity{ProviderType: "flowtest", ProviderID: "p1", ExternalID: "ext-1"}
	svc := flowService(t, rdb, idp, identity)

	h := NewPortalHandler(PortalHandlerOpts{
		Svc:       svc,
		Resolver:  bindErrResolver{err: registry.ErrExternalUserDeleted},
		TenantID:  tenantID,
		PortalURL: "http://portal.test",
	})

	state := seedState(t, rdb, idpID, tenantID, "/apps")
	r := gin.New()
	r.GET("/callback", h.callback)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, ownBrowser(httptest.NewRequest(http.MethodGet, "/callback?state="+state+"&code=authcode", nil), state))

	if w.Code != http.StatusFound {
		t.Fatalf("want 302, got %d (body=%s)", w.Code, w.Body.String())
	}
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "reason=external_user_deleted") {
		t.Fatalf("expected reason=external_user_deleted, got %s", loc)
	}
	if strings.Contains(strings.ToLower(loc), "deleted account") {
		// The sentinel's own message text ("the account behind this external
		// identity was deleted") must not additionally leak alongside the slug.
		t.Fatalf("redirect leaks sentinel message text: %s", loc)
	}
}

// TestPortalCallback_Bind_ExternalIDTaken_UsesStableSlug covers finishBind's
// error branch (the one the user domain's BindExternalIdentity realistically returns
// today): a live conflict must produce the named slug.
func TestPortalCallback_Bind_ExternalIDTaken_UsesStableSlug(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	const (
		idpID    = int64(901)
		tenantID = int64(42)
		userID   = int64(4004)
	)
	idp := &ExternalIDP{ID: idpID, TenantID: tenantID, Type: "flowtest", Code: "p1", Config: datatypes.JSON("{}")}
	identity := ExternalIdentity{ProviderType: "flowtest", ProviderID: "p1", ExternalID: "ext-taken"}
	svc := flowService(t, rdb, idp, identity)
	spy := &bindSpy{err: registry.ErrExternalIDTaken}

	h := NewPortalHandler(PortalHandlerOpts{
		Svc:          svc,
		TenantID:     tenantID,
		PortalURL:    "http://portal.test",
		BindIdentity: spy.Bind,
	})

	state := seedBindState(t, rdb, idpID, tenantID, userID, "http://portal.test/security")
	r := gin.New()
	r.GET("/callback", withActor(auditctx.Actor{ActorID: userID, TenantID: tenantID}), h.callback)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, ownBrowser(httptest.NewRequest(http.MethodGet, "/callback?state="+state+"&code=authcode", nil), state))

	if w.Code != http.StatusFound {
		t.Fatalf("want 302, got %d (body=%s)", w.Code, w.Body.String())
	}
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "reason=external_id_taken") {
		t.Fatalf("expected reason=external_id_taken, got %s", loc)
	}
}

// TestPortalCallback_Bind_UnexpectedError_NeverLeaksRawText is the test the
// coordinator asked for by name: it fails if url.QueryEscape(err.Error()) (or
// any equivalent) is reintroduced at finishBind's bindIdentity error branch.
// The error deliberately carries text (a driver message, a constraint name)
// that must never be visible anywhere in the redirect.
func TestPortalCallback_Bind_UnexpectedError_NeverLeaksRawText(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	const (
		idpID    = int64(902)
		tenantID = int64(42)
		userID   = int64(5005)
	)
	idp := &ExternalIDP{ID: idpID, TenantID: tenantID, Type: "flowtest", Code: "p1", Config: datatypes.JSON("{}")}
	identity := ExternalIdentity{ProviderType: "flowtest", ProviderID: "p1", ExternalID: "ext-db-fail"}
	svc := flowService(t, rdb, idp, identity)
	sensitive := fmt.Errorf(
		"create identity: %w",
		fmt.Errorf("pq: SQLSTATE 23505 constraint %q on relation \"mxid_user_identity\" internal-secret-detail", "uk_user_identity_external"),
	)
	spy := &bindSpy{err: sensitive}

	h := NewPortalHandler(PortalHandlerOpts{
		Svc:          svc,
		TenantID:     tenantID,
		PortalURL:    "http://portal.test",
		BindIdentity: spy.Bind,
	})

	state := seedBindState(t, rdb, idpID, tenantID, userID, "http://portal.test/security")
	r := gin.New()
	r.GET("/callback", withActor(auditctx.Actor{ActorID: userID, TenantID: tenantID}), h.callback)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, ownBrowser(httptest.NewRequest(http.MethodGet, "/callback?state="+state+"&code=authcode", nil), state))

	if w.Code != http.StatusFound {
		t.Fatalf("want 302, got %d (body=%s)", w.Code, w.Body.String())
	}
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "reason="+authFailureSlugGeneric) {
		t.Fatalf("expected the generic slug, got %s", loc)
	}
	for _, fragment := range []string{"pq:", "SQLSTATE", "constraint", "internal-secret-detail", "create identity"} {
		if strings.Contains(loc, fragment) {
			t.Fatalf("redirect %q leaks raw error fragment %q", loc, fragment)
		}
	}
}
