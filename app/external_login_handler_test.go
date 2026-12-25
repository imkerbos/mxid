package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"gorm.io/datatypes"

	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/internal/domain/user"
	"github.com/imkerbos/mxid/pkg/ee/registry"
	"github.com/imkerbos/mxid/pkg/externalidp"
	"github.com/imkerbos/mxid/pkg/tenantscope"
)

// flowConnector is an upstream provider that always authenticates the same person.
type flowConnector struct{ person *externalidp.ExternalIdentity }

func (flowConnector) Type() string { return "flowtest" }
func (flowConnector) Authorize(_ context.Context, r *externalidp.AuthorizeRequest) (*externalidp.AuthorizeResponse, error) {
	return &externalidp.AuthorizeResponse{URL: "https://idp.example/authorize?state=" + r.State, ConnectorState: nil}, nil
}
func (f flowConnector) Exchange(context.Context, *externalidp.CallbackRequest) (*externalidp.ExternalIdentity, error) {
	return f.person, nil
}

// extBrowser drives the real external-IdP routes and keeps the cookies.
type extBrowser struct {
	r       *gin.Engine
	cookies map[string]string
	person  *externalidp.ExternalIdentity // who the provider says signed in; alice by default
}

func newExtBrowser(t *testing.T, x *extLogin, mfa bool) *extBrowser {
	t.Helper()
	if err := x.db.AutoMigrate(&externalidp.ExternalIDP{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := x.db.WithContext(x.ctx).Create(&externalidp.ExternalIDP{
		ID: 5, TenantID: extTenant, Type: "flowtest", Name: "p1", Code: "p1",
		Config: datatypes.JSON("{}"), Status: externalidp.StatusEnabled, AutoCreate: true,
	}).Error; err != nil {
		t.Fatalf("seed idp: %v", err)
	}
	person := &externalidp.ExternalIdentity{ProviderType: "flowtest", ProviderID: "p1", ExternalID: "ext-1", Username: "alice"}
	connectors := externalidp.NewRegistry()
	connectors.Register("flowtest", func(*externalidp.ExternalIDP) (externalidp.Provider, error) { return flowConnector{person}, nil })
	svc := externalidp.NewService(externalidp.NewRepository(x.db), nil, x.rdb, connectors, nil, nil)
	resolver := extResolver{x}

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Request = c.Request.WithContext(tenantscope.WithTenant(c.Request.Context(), extTenant))
	})
	externalidp.NewPortalHandler(externalidp.PortalHandlerOpts{
		Svc: svc, Resolver: resolver, SessionMgr: x.sessions, TenantID: extTenant,
		BaseURL: "http://mxid.example", PortalURL: "http://mxid.example", CookieName: "mxid_portal_sid",
		MFAChallengeRequired: func(context.Context, int64, int64) bool { return mfa },
		VerifyStepUpTOTP:     x.gate.verifyTOTP,
		BindIdentity:         bindIdentityAdapter(x.module.Service),
	}).RegisterRoutes(r.Group("/api/v1/portal-public"), nil)
	externalidp.NewConsoleHandler(externalidp.ConsoleHandlerOpts{
		Svc: svc, Resolver: resolver, SessionMgr: x.sessions, TenantID: extTenant,
		BaseURL: "http://mxid.example", ConsoleURL: "http://mxid.example", CookieName: "mxid_console_sid",
		Gate: func(context.Context, int64, int64) error { return nil },
	}).RegisterRoutes(r.Group("/api/v1/console-public"))
	return &extBrowser{r: r, cookies: map[string]string{}, person: person}
}

type extResolver struct{ x *extLogin }

func (r extResolver) Resolve(ctx context.Context, in *externalidp.ResolverInput) (int64, string, error) {
	seam := extInput(in.Username, in.AutoCreate)
	seam.Email, seam.Phone = in.Email, in.Phone
	return r.x.resolve(ctx, seam)
}

func (b *extBrowser) do(method, target, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range b.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	w := httptest.NewRecorder()
	b.r.ServeHTTP(w, req)
	for _, ck := range w.Result().Cookies() {
		b.cookies[ck.Name] = ck.Value
	}
	return w
}

// signIn runs start and callback and returns the callback's redirect.
func (b *extBrowser) signIn(t *testing.T, entry string) *url.URL {
	t.Helper()
	base := "/api/v1/" + entry + "-public/auth/external/p1"
	started, err := url.Parse(b.do(http.MethodGet, base+"/start", "").Header().Get("Location"))
	if err != nil || started.Query().Get("state") == "" {
		t.Fatalf("start did not reach the provider: %v %v", started, err)
	}
	w := b.do(http.MethodGet, base+"/callback?code=c&state="+started.Query().Get("state"), "")
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil || w.Code != http.StatusFound {
		t.Fatalf("callback: code=%d location=%v err=%v", w.Code, loc, err)
	}
	return loc
}

func (b *extBrowser) answer(t *testing.T, step, token string) *httptest.ResponseRecorder {
	t.Helper()
	if token == "" {
		t.Fatalf("the callback did not park the login for the %s step", step)
	}
	body, _ := json.Marshal(map[string]string{"token": token, "code": extCode})
	return b.do(http.MethodPost, "/api/v1/portal-public/auth/external/"+step+"/verify", string(body))
}

func (b *extBrowser) hasSession() bool {
	return b.cookies["mxid_portal_sid"] != "" || b.cookies["mxid_console_sid"] != "" || b.cookies["mxid_proto_sid"] != ""
}

// Through the real routes: a session for an active account, none for any other.
func TestExternalLoginRoutes_SessionOnlyForActiveAccount(t *testing.T) {
	statuses := map[string]int{"active": user.StatusActive, "locked": user.StatusLocked, "disabled": user.StatusDisabled}
	for name, status := range statuses {
		allowed := status == user.StatusActive
		for _, entry := range []string{"portal", "console"} {
			t.Run(name+"/bound/"+entry, func(t *testing.T) {
				x := newExtLogin(t)
				x.seedUser(t, status, true)
				b := newExtBrowser(t, x, false)
				loc := b.signIn(t, entry)
				if b.hasSession() != allowed {
					t.Fatalf("session = %v, want %v (redirect %s)", b.hasSession(), allowed, loc)
				}
				if !allowed && loc.Query().Get("reason") != "external_auth_failed" {
					t.Errorf("reason = %q, want the generic one", loc.Query().Get("reason"))
				}
			})
		}
		t.Run(name+"/changed while the mfa step waits", func(t *testing.T) {
			x := newExtLogin(t)
			x.seedUser(t, user.StatusActive, true)
			b := newExtBrowser(t, x, true)
			loc := b.signIn(t, "portal")
			x.setStatus(t, status)
			w := b.answer(t, "mfa", loc.Query().Get("ext_mfa"))
			if b.hasSession() != allowed {
				t.Fatalf("session = %v, want %v (%s)", b.hasSession(), allowed, w.Body)
			}
		})
		t.Run(name+"/link to an existing account", func(t *testing.T) {
			x := newExtLogin(t)
			x.seedUser(t, status, false)
			b := newExtBrowser(t, x, false)
			loc := b.signIn(t, "portal")
			w := b.answer(t, "link", loc.Query().Get("ext_link"))
			if b.hasSession() != allowed {
				t.Fatalf("session = %v, want %v (%s)", b.hasSession(), allowed, w.Body)
			}
			var bindings int64
			if err := x.db.WithContext(x.ctx).Model(&user.UserIdentity{}).Count(&bindings).Error; err != nil {
				t.Fatalf("count bindings: %v", err)
			}
			if (bindings == 1) != allowed {
				t.Errorf("bindings = %d after the link step", bindings)
			}
		})
	}
}

// A refused account's email or phone stops account creation, and the browser
// sees what it sees when the provider may not create accounts at all.
func TestExternalLoginRoutes_ContactOfDisabledAccount(t *testing.T) {
	signIn := func(t *testing.T, email, phone string, autoCreate bool) *url.URL {
		x := newExtLogin(t)
		x.seedHolder(t, extUser, "alice", extEmail, extPhone, user.StatusDisabled)
		b := newExtBrowser(t, x, false)
		if err := x.db.WithContext(x.ctx).Model(&externalidp.ExternalIDP{}).Where("id = ?", 5).
			Update("auto_create", autoCreate).Error; err != nil {
			t.Fatalf("set auto_create: %v", err)
		}
		b.person.Username, b.person.Email, b.person.Phone = "a.smith", email, phone
		loc := b.signIn(t, "portal")
		if b.hasSession() {
			t.Errorf("a session was issued (redirect %s)", loc)
		}
		x.assertRows(t, 1, 0, 0)
		return loc
	}
	off := signIn(t, extEmail, extPhone, false)
	for name, c := range map[string][2]string{"email": {extEmail, ""}, "phone": {"", extPhone}} {
		t.Run(name, func(t *testing.T) {
			if loc := signIn(t, c[0], c[1], true); loc.String() != off.String() {
				t.Errorf("redirect = %s, want the auto_create off one, %s", loc, off)
			}
		})
	}
}

// passedPasskey accepts every federated passkey answer.
type passedPasskey struct{ authn.PasskeyVerifier }

func (passedPasskey) FinishFederated(context.Context, string, string, int64, string, string, []byte) error {
	return nil
}

// A passkey answers the same parked steps as a code, so it is followed by the
// same status check.
func TestExternalLogin_PasskeyStepRechecksStatus(t *testing.T) {
	for _, purpose := range []string{registry.FederatedPasskeyMFA, registry.FederatedPasskeyLink} {
		finish := func(x *extLogin) error {
			x.gate.engine.SetPasskeyVerifier(passedPasskey{})
			return x.gate.verifyPasskey(x.ctx, purpose, "token", extUser, "192.0.2.10", "ceremony", nil)
		}
		for _, tc := range refusedStatuses {
			x := newExtLogin(t)
			x.seedUser(t, tc.status, true)
			if err := finish(x); !errors.Is(err, errExternalLoginRefused) {
				t.Errorf("%s/%s: err = %v, want a refusal", purpose, tc.name, err)
			}
		}
		x := newExtLogin(t)
		x.seedUser(t, user.StatusActive, true)
		if err := finish(x); err != nil {
			t.Errorf("%s/active: refused: %v", purpose, err)
		}
	}
}
