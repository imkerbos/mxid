package externalidp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"

	"github.com/imkerbos/mxid/pkg/ee/registry"
	"github.com/imkerbos/mxid/pkg/errcode"
	"github.com/imkerbos/mxid/pkg/session"
)

const (
	finishUser   = int64(4242)
	finishTenant = int64(42)
	// testBrowser is the secret of the browser that started every parked login.
	testBrowser = "the-same-browser"
)

// finishEnv is the parked-login half of the portal routes, with every proof
// accepted unless a test says otherwise.
type finishEnv struct {
	r     *gin.Engine
	svc   *Service
	mgr   *session.Manager
	binds atomic.Int32
	opts  PortalHandlerOpts
}

func newFinishEnv(t *testing.T, mutate func(*PortalHandlerOpts)) *finishEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	rdb := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	e := &finishEnv{
		svc: &Service{rdb: rdb, registry: NewRegistry()},
		mgr: session.NewManager(rdb, 30*time.Minute, 12*time.Hour),
	}
	e.opts = PortalHandlerOpts{
		Svc: e.svc, SessionMgr: e.mgr, TenantID: finishTenant, PortalURL: "http://portal.test",
		VerifyStepUpTOTP: func(context.Context, int64, string, string) error { return nil },
		BindIdentity: func(context.Context, *registry.BindIdentityInput) error {
			e.binds.Add(1)
			return nil
		},
		FederatedPasskey: &registry.FederatedPasskey{
			MFAMethods:  func(context.Context, int64) ([]string, error) { return []string{"webauthn"}, nil },
			LinkOffered: func(context.Context) bool { return true },
			Begin: func(context.Context, string, string, int64, string) (string, any, error) {
				return "c", map[string]any{}, nil
			},
			Finish: func(context.Context, string, string, int64, string, string, []byte) error { return nil },
		},
	}
	if mutate != nil {
		mutate(&e.opts)
	}
	e.r = gin.New()
	NewPortalHandler(e.opts).RegisterRoutes(e.r.Group(""), nil)
	return e
}

func (e *finishEnv) park(t *testing.T, step, finalURL string) string {
	t.Helper()
	var tok string
	var err error
	if step == "link" {
		tok, err = e.svc.StorePendingLink(context.Background(), PendingLink{
			CandidateUserID: finishUser, TenantID: finishTenant, ProviderType: "test", ExternalID: "ext-1", FinalURL: finalURL, BrowserHash: browserHash(testBrowser),
		})
	} else {
		tok, err = e.svc.StorePendingMFA(context.Background(), PendingMFA{
			UserID: finishUser, TenantID: finishTenant, Provider: "test", FinalURL: finalURL, BrowserHash: browserHash(testBrowser),
		})
	}
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (e *finishEnv) do(method, path string, body any) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(method, "/auth/external"+path, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: pendingLinkCookie, Value: testBrowser})
	req.AddCookie(&http.Cookie{Name: pendingMFACookie, Value: testBrowser})
	w := httptest.NewRecorder()
	e.r.ServeHTTP(w, req)
	return w
}

// finish answers a parked step with a code or a passkey.
func (e *finishEnv) finish(step, tok string, passkey bool) *httptest.ResponseRecorder {
	if passkey {
		return e.do(http.MethodPost, "/"+step+"/webauthn/finish", map[string]any{"token": tok, "ceremony": "c", "credential": map[string]any{}})
	}
	return e.do(http.MethodPost, "/"+step+"/verify", map[string]any{"token": tok, "code": "123456"})
}

func (e *finishEnv) sessions(t *testing.T, ns string) int {
	t.Helper()
	ss, err := e.mgr.ListByUser(context.Background(), ns, finishUser)
	if err != nil {
		t.Fatal(err)
	}
	return len(ss)
}

// One parked token buys one session and one binding, however many proofs for it
// verify at the same moment. The barrier holds every request between "the token
// is there" and "the proof verified", which is where the old order lost.
func TestParkedTokenHasOneWinner(t *testing.T) {
	const n = 8
	for _, step := range []string{"mfa", "link"} {
		t.Run(step, func(t *testing.T) {
			var barrier sync.WaitGroup
			barrier.Add(n)
			meet := func() error { barrier.Done(); barrier.Wait(); return nil }
			e := newFinishEnv(t, func(o *PortalHandlerOpts) {
				o.VerifyStepUpTOTP = func(context.Context, int64, string, string) error { return meet() }
				o.FederatedPasskey.Finish = func(context.Context, string, string, int64, string, string, []byte) error { return meet() }
			})
			tok := e.park(t, step, "/apps")

			results := make([]*httptest.ResponseRecorder, n)
			var wg sync.WaitGroup
			for i := range n {
				wg.Go(func() { results[i] = e.finish(step, tok, i%2 == 0) })
			}
			wg.Wait()

			won := 0
			for _, w := range results {
				if w.Code == http.StatusOK {
					won++
					continue
				}
				if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), strconv.Itoa(errcode.NumInputRejected)) {
					t.Errorf("loser: %d %s, want the expired-token answer", w.Code, w.Body.String())
				}
				if len(w.Result().Cookies()) != 0 {
					t.Error("a loser was given a cookie")
				}
			}
			wantBinds := int32(0)
			if step == "link" {
				wantBinds = 1
			}
			if won != 1 || e.sessions(t, session.NamespacePortal) != 1 || e.sessions(t, session.NamespaceProtocol) != 1 || e.binds.Load() != wantBinds {
				t.Fatalf("%d winners, %d portal sessions, %d proto sessions, %d bindings", won,
					e.sessions(t, session.NamespacePortal), e.sessions(t, session.NamespaceProtocol), e.binds.Load())
			}
		})
	}
}

// A failed consume is not a win: nothing is bound or minted.
func TestConsumeFailureCreatesNothing(t *testing.T) {
	// The token goes between the peek and the finish.
	e := newFinishEnv(t, func(o *PortalHandlerOpts) {
		rdb := o.Svc.rdb
		o.VerifyStepUpTOTP = func(ctx context.Context, _ int64, _, _ string) error { return rdb.FlushAll(ctx).Err() }
	})
	for _, step := range []string{"mfa", "link"} {
		if w := e.finish(step, e.park(t, step, "/apps"), false); w.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", step, w.Code, w.Body.String())
		}
		if e.binds.Load() != 0 || e.sessions(t, session.NamespacePortal) != 0 {
			t.Fatalf("%s: a spent token still bound or minted", step)
		}
	}
	_ = e.svc.rdb.Close()
	if won, err := e.svc.ConsumePendingMFA(context.Background(), "t"); won || err == nil {
		t.Fatalf("store down: won=%v err=%v", won, err)
	}
}

// A capability missing any of its parts is not offered, and never panics.
func TestPartialPasskeyCapabilityIsNotOffered(t *testing.T) {
	for name, drop := range map[string]func(*registry.FederatedPasskey){
		"no Begin":  func(f *registry.FederatedPasskey) { f.Begin = nil },
		"no Finish": func(f *registry.FederatedPasskey) { f.Finish = nil },
	} {
		e := newFinishEnv(t, func(o *PortalHandlerOpts) { drop(o.FederatedPasskey) })
		tok := e.park(t, "mfa", "/apps")
		if w := e.do(http.MethodGet, "/mfa/options?token="+tok, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `["totp"]`) {
			t.Fatalf("%s: options %d %s", name, w.Code, w.Body.String())
		}
		link := e.park(t, "link", "/apps")
		if w := e.do(http.MethodGet, "/link/preview?token="+link, nil); !strings.Contains(w.Body.String(), `"passkey":false`) {
			t.Fatalf("%s: preview %s", name, w.Body.String())
		}
		for _, w := range []*httptest.ResponseRecorder{
			e.do(http.MethodPost, "/mfa/webauthn/begin", map[string]string{"token": tok}),
			e.finish("mfa", tok, true),
			e.finish("link", link, true),
		} {
			if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), strconv.Itoa(errcode.NumPasskeyUnavailable)) {
				t.Fatalf("%s: %d %s", name, w.Code, w.Body.String())
			}
		}
	}
}

// Not knowing the account's factors is an error, not "TOTP only".
func TestMFAOptionsLookupErrorIsAnError(t *testing.T) {
	e := newFinishEnv(t, func(o *PortalHandlerOpts) {
		o.FederatedPasskey.MFAMethods = func(context.Context, int64) ([]string, error) { return nil, errors.New("db down") }
	})
	w := e.do(http.MethodGet, "/mfa/options?token="+e.park(t, "mfa", "/apps"), nil)
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "totp") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

// The destination of a parked login is re-checked when it finishes, whichever
// proof finished it: a tampered entry never becomes an open redirect.
func TestFederatedFinishRechecksTheRedirect(t *testing.T) {
	e := newFinishEnv(t, nil)
	for _, step := range []string{"mfa", "link"} {
		for _, passkey := range []bool{false, true} {
			for final, want := range map[string]string{
				"/apps":                      "/apps",
				"https://attacker.example/x": "",
				"//attacker.example/x":       "",
			} {
				w := e.finish(step, e.park(t, step, final), passkey)
				var b struct {
					Data struct {
						Redirect string `json:"redirect"`
					} `json:"data"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil || w.Code != http.StatusOK {
					t.Fatalf("%d %s", w.Code, w.Body.String())
				}
				got := b.Data.Redirect
				if strings.Contains(got, "attacker") || (want != "" && got != want) || got == "" {
					t.Errorf("%s passkey=%v: final %q redirected to %q", step, passkey, final, got)
				}
			}
		}
	}
}
