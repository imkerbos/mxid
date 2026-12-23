package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/internal/domain/setting"
	"github.com/imkerbos/mxid/internal/domain/user"
	"github.com/imkerbos/mxid/internal/gateway/portal"
	"github.com/imkerbos/mxid/pkg/crypto"
	"github.com/imkerbos/mxid/pkg/mailer"
	"github.com/imkerbos/mxid/pkg/tenantscope"
)

const (
	storedEmail  = "Alice@Example.com"
	magicPath    = "/auth/magic-link/send"
	forgotPath   = "/password/forgot"
	mailPassword = "right-password"
)

// mailLogin serves the two routes that mail a credential, over the real user
// repository. A dev_link in the answer means a credential was issued.
type mailLogin struct {
	*extLogin
	router *gin.Engine
	users  portal.UserQuerier
	logs   *observer.ObservedLogs
	logger *zap.Logger
}

func newMailLogin(t *testing.T, m *mailer.Mailer) *mailLogin {
	t.Helper()
	gin.SetMode(gin.TestMode)
	x := newExtLogin(t)
	core, logs := observer.New(zapcore.DebugLevel)
	logger := zap.New(core)
	users := buildPortalUserQuerier(x.module, logger)

	r := gin.New()
	portal.RegisterMagicLinkRoutes(r.Group(""), portal.NewMagicLinkHandler(portal.MagicLinkHandlerOpts{
		Redis: x.rdb, Users: users, Logger: logger, SessionMgr: x.sessions, Mailer: m,
		DefaultTID: extTenant, DevFallback: true, PortalURL: "https://portal.example.com",
	}))
	reset := portal.NewPasswordResetHandler(x.rdb, users, logger, "https://portal.example.com", m, extTenant, nil)
	reset.SetDevFallback(true)
	portal.RegisterPasswordResetRoutes(r.Group(""), reset)
	return &mailLogin{extLogin: x, router: r, users: users, logs: logs, logger: logger}
}

func (l *mailLogin) ask(t *testing.T, path, email string) (status int, body, link string) {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"email": email})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	l.router.ServeHTTP(w, req)
	var reply struct {
		Code int             `json:"code"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
		t.Fatalf("decode %s: %v", w.Body.String(), err)
	}
	var data struct {
		DevLink string `json:"dev_link"`
	}
	if err := json.Unmarshal(reply.Data, &data); err != nil {
		t.Fatalf("decode %s: %v", reply.Data, err)
	}
	return w.Code, string(reply.Data), data.DevLink
}

func TestMailedCredential_FindsAddressInAnyCase(t *testing.T) {
	for _, path := range []string{magicPath, forgotPath} {
		for _, typed := range []string{"alice@example.com", storedEmail} {
			t.Run(path+" "+typed, func(t *testing.T) {
				l := newMailLogin(t, nil)
				l.seedHolder(t, extUser, "alice", storedEmail, "", user.StatusActive)
				if status, body, link := l.ask(t, path, typed); status != http.StatusOK || link == "" {
					t.Errorf("no credential issued: HTTP %d %s", status, body)
				}
			})
		}
	}
}

// An address two accounts hold must answer exactly as an unknown one.
func TestMailedCredential_AmbiguousAddressLooksUnknown(t *testing.T) {
	for _, path := range []string{magicPath, forgotPath} {
		t.Run(path, func(t *testing.T) {
			l := newMailLogin(t, nil)
			l.seedHolder(t, 1, "alice", storedEmail, "", user.StatusActive)
			l.seedHolder(t, 2, "bob", "alice@example.com", "", user.StatusActive)

			unknownStatus, unknownBody, _ := l.ask(t, path, "nobody@example.com")
			for _, typed := range []string{"alice@example.com", storedEmail} {
				status, body, link := l.ask(t, path, typed)
				if link != "" || status != unknownStatus || body != unknownBody {
					t.Errorf("%s: HTTP %d %s, unknown address: HTTP %d %s", typed, status, body, unknownStatus, unknownBody)
				}
			}
			if keys := l.rdb.Keys(l.ctx, "*").Val(); len(keys) != 0 {
				t.Errorf("a credential was stored: %v", keys)
			}

			entries := l.logs.All()
			if len(entries) != 2 {
				t.Fatalf("%d log entries, want one per refused request", len(entries))
			}
			for _, e := range entries {
				if ids := e.ContextMap()["user_ids"]; !reflect.DeepEqual(ids, []any{int64(1), int64(2)}) {
					t.Errorf("logged ids = %v", ids)
				}
				if raw, _ := json.Marshal(e.ContextMap()); strings.Contains(strings.ToLower(e.Message+string(raw)), "alice@") {
					t.Errorf("the log carries the address: %s %s", e.Message, raw)
				}
			}
		})
	}
}

// The matched account's own address gets the mail, not the one typed into a
// public form. Tests cannot reach an SMTP server (the dialer blocks loopback),
// so the template checks the recipient: any other address fails to render, and
// a mail that renders stops at "SMTP is not enabled".
func TestMailedCredential_GoesToStoredAddress(t *testing.T) {
	for _, path := range []string{magicPath, forgotPath} {
		t.Run(path, func(t *testing.T) {
			db := newExtLogin(t).db
			if err := db.AutoMigrate(&setting.Setting{}); err != nil {
				t.Fatalf("migrate: %v", err)
			}
			tmpl := setting.MailTemplate{Body: `{{if ne .User.Email "` + storedEmail + `"}}{{index .User.Email 999}}{{end}}`}
			value, err := json.Marshal(setting.MailTemplates{MagicLink: tmpl, PasswordReset: tmpl})
			if err != nil {
				t.Fatal(err)
			}
			if err := db.WithContext(tenantscope.WithTenant(context.Background(), extTenant)).Create(&setting.Setting{
				Key: setting.KeyMailTemplates, TenantID: extTenant, Value: value,
			}).Error; err != nil {
				t.Fatalf("seed templates: %v", err)
			}
			settings := setting.NewService(setting.NewRepository(db), nil)

			l := newMailLogin(t, mailer.New(settings))
			l.seedHolder(t, extUser, "alice", storedEmail, "", user.StatusActive)
			l.ask(t, path, "alice@example.com")
			failed := l.logs.FilterLevelExact(zapcore.WarnLevel).All()
			if len(failed) != 1 || failed[0].ContextMap()["error"] != mailer.ErrDisabled.Error() {
				t.Errorf("send result = %+v, want only %q", failed, mailer.ErrDisabled)
			}
		})
	}
}

func TestPasswordLogin_ByEmailInAnyCase(t *testing.T) {
	signIn := func(t *testing.T, l *mailLogin, identifier string) authn.AuthStatus {
		t.Helper()
		p := authn.NewLocalProvider(authn.BuildAuthQuerierWithEmail(
			func(ctx context.Context, tenantID int64, name string) (*authn.UserAuth, error) {
				_, err := l.module.Repo.GetByUsername(ctx, tenantID, name)
				return nil, err
			},
			func(ctx context.Context, tenantID int64, email string) (*authn.UserAuth, error) {
				u, err := accountByEmail(ctx, l.module.Repo, l.logger, tenantID, email)
				if err != nil {
					return nil, err
				}
				return &authn.UserAuth{ID: u.ID, Username: u.Username, PasswordHash: u.PasswordHash, Status: u.Status}, nil
			},
		))
		res, err := p.Authenticate(l.ctx, &authn.AuthRequest{TenantID: extTenant,
			Credentials: map[string]string{"username": identifier, "password": mailPassword}})
		if err != nil {
			t.Fatalf("authenticate: %v", err)
		}
		return res.Status
	}
	hash, err := crypto.HashPassword(mailPassword)
	if err != nil {
		t.Fatal(err)
	}
	l := newMailLogin(t, nil)
	l.seedHolder(t, extUser, "alice", storedEmail, "", user.StatusActive)
	if err := l.module.Repo.UpdatePassword(l.ctx, extUser, hash); err != nil {
		t.Fatal(err)
	}
	if got := signIn(t, l, "alice@example.com"); got != authn.AuthSuccess {
		t.Errorf("status = %v, want success", got)
	}
	l.seedHolder(t, 8, "bob", "alice@example.com", "", user.StatusActive)
	for _, typed := range []string{"alice@example.com", storedEmail} {
		if got := signIn(t, l, typed); got != authn.AuthFailed {
			t.Errorf("%s held by two accounts: status = %v, want the unknown-account failure", typed, got)
		}
	}
}

func TestPortalProfile_EmailCase(t *testing.T) {
	l := newMailLogin(t, nil)
	l.seedHolder(t, 1, "alice", storedEmail, "", user.StatusActive)
	l.seedHolder(t, 2, "bob", "bob@example.com", "", user.StatusActive)
	stored := func() string {
		info, err := l.users.GetByID(l.ctx, 2)
		if err != nil {
			t.Fatal(err)
		}
		return info.Email
	}

	err := l.users.UpdateProfile(l.ctx, 2, "", "", "alice@example.com")
	if !errors.Is(err, user.ErrEmailExists) {
		t.Errorf("someone else's address: err = %v, want ErrEmailExists", err)
	}
	if got := stored(); got != "bob@example.com" {
		t.Errorf("a refused change stored %q", got)
	}
	if err := l.users.UpdateProfile(l.ctx, 2, "", "", "Bob@Example.com"); err != nil || stored() != "Bob@Example.com" {
		t.Errorf("new case for the user's own address: err %v, stored %q", err, stored())
	}

	l.module.Repo = brokenLookup{Repository: l.module.Repo, emailErr: errors.New("database is down")}
	if err := l.users.UpdateProfile(l.ctx, 2, "", "", "carol@example.com"); err == nil {
		t.Error("a change went through while the lookup was failing")
	}
}

func TestExternalLogin_CaseVariantEmailLeftBlank(t *testing.T) {
	x := newExtLogin(t)
	x.seedHolder(t, extUser, "alice", storedEmail, "", user.StatusActive)
	id, _, err := x.resolve(x.ctx, newPersonInput("alice@example.com", ""))
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	u, err := x.module.Repo.GetByID(x.ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if u.Email != nil {
		t.Errorf("new account took %q, which another account holds", *u.Email)
	}
}
