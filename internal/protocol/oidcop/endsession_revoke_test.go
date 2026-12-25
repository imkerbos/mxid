package oidcop

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/imkerbos/mxid/internal/protocol/resolver"
)

const (
	euOther = int64(43)
	euCode  = "acme"
)

// newRevokeEnv has two apps with one subject strategy, and two users.
func newRevokeEnv(t *testing.T, strategy string) *rsEnv {
	t.Helper()
	env := newRSEnv(t)
	env.portalHome = esPortal
	env.storage.claims.(*ClaimsStore).tenants = &fakeClaimsTenants{code: euCode}
	env.identity.users[rsUserID].Email = "alice@example.com"
	env.identity.users[euOther] = &resolver.IdentityInfo{ID: euOther, TenantID: rsTenant, Username: "bob", Email: "bob@example.com", Status: 1}
	for _, id := range []string{rsLegacy, rsMCPClient} {
		env.apps.apps[id].SubjectStrategy = strategy
	}
	return env
}

type euTokens struct{ id, access, refresh string }

func (e *rsEnv) signIn(clientID string, userID int64, sid string) euTokens {
	e.t.Helper()
	status, tok := e.exchange(clientID, e.loginAs(clientID, userID, sid, nil), nil)
	if status != http.StatusOK {
		e.t.Fatalf("exchange = %d %v", status, tok)
	}
	return euTokens{tok["id_token"].(string), tok["access_token"].(string), tok["refresh_token"].(string)}
}

// logout ends the session the hint names, and requires the server to accept it.
func (e *rsEnv) logout(hint string) {
	e.t.Helper()
	if got := e.endSession(http.MethodGet, url.Values{"id_token_hint": {hint}}); got.status != http.StatusFound || got.location != esPortal {
		e.t.Fatalf("end-session = %d %q %s", got.status, got.location, got.body)
	}
}

func (e *rsEnv) accessWorks(access string) bool {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+rsMountPrefix+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+access)
	resp, err := rsHTTP.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// refreshWorks spends the token.
func (e *rsEnv) refreshWorks(clientID, refresh string) bool {
	e.t.Helper()
	status, _ := e.refresh(clientID, refresh, nil)
	return status == http.StatusOK
}

func TestEndSession_RevokesUnderEverySubjectStrategy(t *testing.T) {
	for strategy, sub := range map[string]string{
		resolver.StrategyUsername:         "alice",
		resolver.StrategyUsernameSuffixed: "alice@" + euCode,
		resolver.StrategyEmail:            "alice@example.com",
		resolver.StrategyPersistentID:     "42",
		resolver.StrategyPairwise:         "", // opaque
	} {
		for _, sid := range []string{"", "sid-a"} {
			t.Run(strategy+"/sid="+sid, func(t *testing.T) {
				env := newRevokeEnv(t, strategy)
				first := env.signIn(rsLegacy, rsUserID, sid)
				second := env.signIn(rsLegacy, rsUserID, "sid-other-device")
				otherUser := env.signIn(rsLegacy, euOther, "sid-b")
				otherApp := env.signIn(rsMCPClient, rsUserID, sid)
				if got := jwtClaims(t, first.id)["sub"]; sub != "" && got != sub {
					t.Fatalf("sub = %v, want %s", got, sub)
				}

				env.logout(first.id)

				for name, tok := range map[string]euTokens{"this login": first, "another login": second} {
					if env.accessWorks(tok.access) {
						t.Errorf("%s: the access token still works", name)
					}
					if env.refreshWorks(rsLegacy, tok.refresh) {
						t.Errorf("%s: the refresh token still works", name)
					}
				}
				if !env.accessWorks(otherUser.access) || !env.refreshWorks(rsLegacy, otherUser.refresh) {
					t.Error("another user's tokens were revoked")
				}
				if !env.refreshWorks(rsMCPClient, otherApp.refresh) {
					t.Error("the user's tokens at another client were revoked")
				}
			})
		}
	}
}

// euDirectory answers the name lookups from the users the env signs in.
type euDirectory struct {
	env *rsEnv
	err error
}

func (d *euDirectory) find(tenantID int64, match func(*resolver.IdentityInfo) bool) ([]int64, error) {
	if d.err != nil {
		return nil, d.err
	}
	d.env.identity.mu.Lock()
	defer d.env.identity.mu.Unlock()
	var ids []int64
	for id, u := range d.env.identity.users {
		if u.TenantID == tenantID && match(u) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids, nil
}

func (d *euDirectory) UserIDsByUsername(_ context.Context, tenantID int64, name string) ([]int64, error) {
	return d.find(tenantID, func(u *resolver.IdentityInfo) bool { return strings.EqualFold(u.Username, name) })
}

func (d *euDirectory) UserIDsByEmail(_ context.Context, tenantID int64, email string) ([]int64, error) {
	return d.find(tenantID, func(u *resolver.IdentityInfo) bool { return strings.EqualFold(u.Email, email) })
}

type euTenants struct{ err error }

func (t euTenants) GetTenantCode(_ context.Context, id int64) (string, error) {
	if id != rsTenant {
		return "", t.err
	}
	return euCode, t.err
}

// newPreUpgradeEnv can sign users in the way they were before the user behind an
// id_token was recorded.
func newPreUpgradeEnv(t *testing.T, strategy string) (*rsEnv, *euDirectory) {
	t.Helper()
	env := newRevokeEnv(t, strategy)
	dir := &euDirectory{env: env}
	env.storage.WithSubjectUsers(dir, euTenants{}, rsTenant)
	return env, dir
}

// forgetHints leaves Redis as an earlier version would have: the token records
// and both indexes, keyed by the internal user id, and nothing else.
func (e *rsEnv) forgetHints() {
	e.t.Helper()
	ctx := context.Background()
	hints, err := e.storage.rdb.Keys(ctx, "oidc:hintuser:*").Result()
	if err != nil || len(hints) == 0 {
		e.t.Fatalf("no record of the id_tokens: %v", err)
	}
	if err := e.storage.rdb.Del(ctx, hints...).Err(); err != nil {
		e.t.Fatal(err)
	}
	left, _ := e.storage.rdb.Keys(ctx, "*").Result()
	for _, k := range left {
		known := false
		for _, p := range []string{"oidc:utk:42:", "oidc:utk:43:", "oidc:token:", "oidc:refresh:", "oidc:refreshfamily:", "oidc:clientusers:", "oidc:code:", "oidc:authreq:"} {
			known = known || strings.HasPrefix(k, p)
		}
		if !known {
			e.t.Fatalf("an earlier version did not write %q", k)
		}
	}
}

func TestEndSession_RevokesTokensIssuedBeforeTheUpgrade(t *testing.T) {
	for _, strategy := range []string{
		"", // unset means username
		resolver.StrategyUsername, resolver.StrategyUsernameSuffixed, resolver.StrategyEmail,
		resolver.StrategyPersistentID, resolver.StrategyPairwise,
	} {
		for _, sid := range []string{"", "sid-a"} {
			t.Run(strategy+"/sid="+sid, func(t *testing.T) {
				env, _ := newPreUpgradeEnv(t, strategy)
				tok := env.signIn(rsLegacy, rsUserID, sid)
				second := env.signIn(rsLegacy, rsUserID, "sid-other-device")
				otherUser := env.signIn(rsLegacy, euOther, "sid-b")
				otherApp := env.signIn(rsMCPClient, rsUserID, sid)
				env.forgetHints()
				// The same account, respelled since.
				env.identity.users[rsUserID].Username = "Alice"
				env.identity.users[rsUserID].Email = "Alice@Example.com"

				env.logout(tok.id)

				if env.accessWorks(tok.access) || env.refreshWorks(rsLegacy, tok.refresh) || env.refreshWorks(rsLegacy, second.refresh) {
					t.Error("the user's tokens survived")
				}
				if !env.refreshWorks(rsLegacy, otherUser.refresh) || !env.refreshWorks(rsMCPClient, otherApp.refresh) {
					t.Error("someone else's or another client's tokens were revoked")
				}
			})
		}
	}
}

// A token rotated by the new version, with the hint of the old one's login.
func TestEndSession_RevokesAfterRefresh(t *testing.T) {
	env, _ := newPreUpgradeEnv(t, resolver.StrategyUsername)
	tok := env.signIn(rsLegacy, rsUserID, "sid-a")
	env.forgetHints()
	status, next := env.refresh(rsLegacy, tok.refresh, nil)
	if status != http.StatusOK {
		t.Fatalf("refresh = %d %v", status, next)
	}
	// Recorded again, so a rename no longer matters.
	env.identity.users[rsUserID].Username = "renamed"
	env.logout(tok.id)
	if env.refreshWorks(rsLegacy, next["refresh_token"].(string)) {
		t.Error("the rotated token survived")
	}
}

// What a `sub` spells is no longer, or never was, the user it was issued to.
func TestEndSession_NeverCrossesToAnotherUser(t *testing.T) {
	type names struct{ username, email string }
	for name, tc := range map[string]struct {
		issuedAs, now string // strategies
		alice, bob    names  // when alice's hint is used
		username      string // alice's when it was issued
	}{
		"username reassigned": {resolver.StrategyUsername, resolver.StrategyUsername,
			names{"alice2", "a@example.com"}, names{"alice", "b@example.com"}, "alice"},
		"address reassigned": {resolver.StrategyEmail, resolver.StrategyEmail,
			names{"alice", "new@example.com"}, names{"bob", "alice@example.com"}, "alice"},
		"id is another's username": {resolver.StrategyPersistentID, resolver.StrategyUsername,
			names{"alice", "a@example.com"}, names{"42", "b@example.com"}, "alice"},
		"username is another's address": {resolver.StrategyUsername, resolver.StrategyEmail,
			names{"bob@example.com", "a@example.com"}, names{"bob", "bob@example.com"}, "bob@example.com"},
		"username looks suffixed": {resolver.StrategyUsername, resolver.StrategyUsernameSuffixed,
			names{"bob@" + euCode, "a@example.com"}, names{"bob", "b@example.com"}, "bob@" + euCode},
	} {
		for _, preUpgrade := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				env, _ := newPreUpgradeEnv(t, tc.issuedAs)
				env.identity.users[rsUserID].Username = tc.username
				alice := env.signIn(rsLegacy, rsUserID, "sid-a")
				bob := env.signIn(rsLegacy, euOther, "sid-b")
				if preUpgrade {
					env.forgetHints()
				}
				env.apps.apps[rsLegacy].SubjectStrategy = tc.now
				for id, n := range map[int64]names{rsUserID: tc.alice, euOther: tc.bob} {
					env.identity.users[id].Username, env.identity.users[id].Email = n.username, n.email
				}

				env.logout(alice.id)

				if !env.accessWorks(bob.access) || !env.refreshWorks(rsLegacy, bob.refresh) {
					t.Error("another user's tokens were revoked")
				}
				if !preUpgrade && env.refreshWorks(rsLegacy, alice.refresh) {
					t.Error("the user's own token survived")
				}
			})
		}
	}
}

// Under persistent_id a `sub` is an id and never a name, even with no record.
func TestEndSession_PersistentIDIsNotAUsername(t *testing.T) {
	env, _ := newPreUpgradeEnv(t, resolver.StrategyPersistentID)
	env.identity.users[euOther].Username = "42"
	alice := env.signIn(rsLegacy, rsUserID, "")
	bob := env.signIn(rsLegacy, euOther, "")
	env.forgetHints()
	env.logout(alice.id)
	if env.refreshWorks(rsLegacy, alice.refresh) || !env.refreshWorks(rsLegacy, bob.refresh) {
		t.Error("the id was taken for a username")
	}
}

// Two people have had one username, and neither login has a session id: only the
// time of the login tells them apart.
func TestEndSession_SameNameDifferentLogin(t *testing.T) {
	for _, preUpgrade := range []bool{false, true} {
		env, _ := newPreUpgradeEnv(t, resolver.StrategyUsername)
		env.authAt = time.Now().Add(-time.Hour)
		alice := env.signIn(rsLegacy, rsUserID, "")
		env.identity.users[rsUserID].Username = "alice2"
		env.identity.users[euOther].Username = "alice"
		env.authAt = time.Now()
		bob := env.signIn(rsLegacy, euOther, "")
		if preUpgrade {
			env.forgetHints()
		}
		env.logout(alice.id)
		if !env.refreshWorks(rsLegacy, bob.refresh) {
			t.Error("another user's tokens were revoked")
		}
		if !preUpgrade && env.refreshWorks(rsLegacy, alice.refresh) {
			t.Error("the user's own token survived")
		}
	}
}

// Every part of the key tells two logins apart, and none runs into the next.
func TestHintUserKey(t *testing.T) {
	seen := map[string]bool{}
	for _, k := range []string{
		kHintUser("a", "b", "c", 1), kHintUser("x", "b", "c", 1), kHintUser("a", "x", "c", 1),
		kHintUser("a", "b", "x", 1), kHintUser("a", "b", "c", 2), kHintUser("a", "b c", "", 1),
		kHintUser("a b", "", "c", 1), kHintUser("a", `b" "c`, "", 1),
	} {
		if seen[k] {
			t.Errorf("two logins share the key %s", k)
		}
		seen[k] = true
	}
}

// An id_token whose user was not recorded could not be signed out later, so none
// is issued.
func TestIDToken_NotIssuedWithoutHintRecord(t *testing.T) {
	env := newRevokeEnv(t, resolver.StrategyUsername)
	refresh := env.signIn(rsLegacy, rsUserID, "sid-a").refresh
	code := env.loginAs(rsLegacy, rsUserID, "sid-b", nil)
	attempts := 0
	env.storage.rdb.AddHook(failRedis(func(cmd redis.Cmder) bool {
		hit := cmd.Name() == "set" && strings.HasPrefix(fmt.Sprint(cmd.Args()[1]), "oidc:hintuser:")
		if hit {
			attempts++
		}
		return hit
	}))
	for name, issue := range map[string]func() (int, map[string]any){
		"code":    func() (int, map[string]any) { return env.exchange(rsLegacy, code, nil) },
		"refresh": func() (int, map[string]any) { return env.refresh(rsLegacy, refresh, nil) },
	} {
		attempts = 0
		status, body := issue()
		if attempts == 0 {
			t.Errorf("%s: no record was attempted", name)
		}
		if status == http.StatusOK || body["id_token"] != nil || body["access_token"] != nil {
			t.Errorf("%s: tokens were issued without a record of the user: %d", name, status)
		}
	}
}

// A hint can come back as long as the login can be refreshed.
func TestHintUserRecord_LivesAsLongAsTheRefreshToken(t *testing.T) {
	env := newRevokeEnv(t, resolver.StrategyUsername)
	const lifetime = 49 * time.Hour // no default
	env.storage.cfg.RefreshTokenLifetime = lifetime
	env.signIn(rsLegacy, rsUserID, "sid-a")
	ctx := context.Background()
	keys, err := env.storage.rdb.Keys(ctx, "oidc:hintuser:*").Result()
	if err != nil || len(keys) != 1 {
		t.Fatalf("records = %v, %v; want one", keys, err)
	}
	if ttl, err := env.storage.rdb.TTL(ctx, keys[0]).Result(); err != nil || ttl != lifetime {
		t.Errorf("record expires in %v (%v), want %v", ttl, err, lifetime)
	}
}

// Two users answer to the name and both hold a login the hint fits, so neither
// can be picked.
func TestEndSession_AmbiguousLoginRevokesNobody(t *testing.T) {
	env, _ := newPreUpgradeEnv(t, resolver.StrategyUsername)
	env.identity.users[euOther].Username = "ALICE"
	env.authAt = time.Now()
	alice := env.signIn(rsLegacy, rsUserID, "")
	other := env.signIn(rsLegacy, euOther, "")
	env.forgetHints()
	env.logout(alice.id)
	for name, tok := range map[string]euTokens{"the user": alice, "the namesake": other} {
		if !env.accessWorks(tok.access) || !env.refreshWorks(rsLegacy, tok.refresh) {
			t.Errorf("%s: tokens were revoked", name)
		}
	}
}

func TestEndSession_PairwisePicksItsHolder(t *testing.T) {
	for _, userID := range []int64{rsUserID, euOther} {
		env, _ := newPreUpgradeEnv(t, resolver.StrategyPairwise)
		tokens := map[int64]euTokens{rsUserID: env.signIn(rsLegacy, rsUserID, "sid-a"), euOther: env.signIn(rsLegacy, euOther, "sid-b")}
		env.forgetHints()
		env.logout(tokens[userID].id)
		for id, tok := range tokens {
			if got := env.refreshWorks(rsLegacy, tok.refresh); got != (id != userID) {
				t.Errorf("signed out user %d: user %d's token works: %v", userID, id, got)
			}
		}
	}
}

// Only the suffix the app adds is removed from a username that has an @ itself.
func TestEndSession_UsernameWithAt(t *testing.T) {
	env, _ := newPreUpgradeEnv(t, resolver.StrategyUsernameSuffixed)
	env.identity.users[rsUserID].Username = "alice@" + euCode + "@x"
	tok := env.signIn(rsLegacy, rsUserID, "sid-a")
	env.forgetHints()
	env.logout(tok.id)
	if env.refreshWorks(rsLegacy, tok.refresh) {
		t.Error("the token survived")
	}
}

func TestEndSession_SharedAppUsesTheDefaultTenant(t *testing.T) {
	env, _ := newPreUpgradeEnv(t, resolver.StrategyUsernameSuffixed)
	env.apps.apps[rsLegacy].TenantID = 0
	tok := env.signIn(rsLegacy, rsUserID, "sid-a")
	env.forgetHints()
	env.logout(tok.id)
	if env.refreshWorks(rsLegacy, tok.refresh) {
		t.Error("the token survived")
	}
}

// failRedis fails the commands that match.
type failRedis func(cmd redis.Cmder) bool

func (f failRedis) DialHook(next redis.DialHook) redis.DialHook { return next }
func (f failRedis) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (f failRedis) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if f(cmd) {
			cmd.SetErr(errors.New("redis: secret detail"))
			return cmd.Err()
		}
		return next(ctx, cmd)
	}
}

// Tokens that may still work must not look like a sign-out.
func TestEndSession_FailureIsReported(t *testing.T) {
	redisFails := func(command, keyPrefix string) func(*rsEnv, *euDirectory) {
		return func(env *rsEnv, _ *euDirectory) {
			env.storage.rdb.AddHook(failRedis(func(cmd redis.Cmder) bool {
				return cmd.Name() == command && len(cmd.Args()) > 1 && strings.HasPrefix(fmt.Sprint(cmd.Args()[1]), keyPrefix)
			}))
		}
	}
	for name, tc := range map[string]struct {
		strategy string
		recorded bool
		arrange  func(*rsEnv, *euDirectory)
	}{
		"record": {resolver.StrategyUsername, true, redisFails("get", "oidc:hintuser:")},
		"index":  {resolver.StrategyUsername, true, redisFails("smembers", "oidc:utk:")},
		"delete tokens": {resolver.StrategyUsername, true, func(env *rsEnv, _ *euDirectory) {
			env.storage.rdb.AddHook(failRedis(func(cmd redis.Cmder) bool {
				return cmd.Name() == "del" && !strings.HasPrefix(fmt.Sprint(cmd.Args()[1]), "oidc:utk:")
			}))
		}},
		"login check":     {resolver.StrategyUsername, false, redisFails("mget", "oidc:refresh:")},
		"client users":    {resolver.StrategyPairwise, false, redisFails("sscan", "oidc:clientusers:")},
		"username lookup": {resolver.StrategyUsername, false, func(_ *rsEnv, d *euDirectory) { d.err = errors.New("secret detail") }},
		"address lookup":  {resolver.StrategyEmail, false, func(_ *rsEnv, d *euDirectory) { d.err = errors.New("secret detail") }},
		"tenant lookup": {resolver.StrategyUsernameSuffixed, false, func(env *rsEnv, d *euDirectory) {
			env.storage.WithSubjectUsers(d, euTenants{err: errors.New("secret detail")}, rsTenant)
		}},
		"not wired": {resolver.StrategyUsername, false, func(env *rsEnv, _ *euDirectory) { env.storage.WithSubjectUsers(nil, nil, 0) }},
		"address held twice": {resolver.StrategyEmail, false, func(env *rsEnv, _ *euDirectory) {
			env.identity.users[euOther].Email = "ALICE@example.com"
		}},
	} {
		t.Run(name, func(t *testing.T) {
			env, dir := newPreUpgradeEnv(t, tc.strategy)
			tok := env.signIn(rsLegacy, rsUserID, "sid-a")
			bob := env.signIn(rsLegacy, euOther, "sid-b")
			if !tc.recorded {
				env.forgetHints()
			}
			tc.arrange(env, dir)
			got := env.endSession(http.MethodGet, url.Values{"id_token_hint": {tok.id}})
			if got.status != http.StatusInternalServerError || got.location != "" {
				t.Errorf("end-session = %d %q, want 500", got.status, got.location)
			}
			if strings.Contains(got.body, "secret") || strings.Contains(got.body, "43") {
				t.Errorf("the cause reached the client: %s", got.body)
			}
			if !env.accessWorks(tok.access) || !env.accessWorks(bob.access) {
				t.Error("tokens were revoked for a user that was not established")
			}
		})
	}
}

// Nobody is named without a hint, so nothing is ended.
func TestEndSession_WithoutHintEndsNothing(t *testing.T) {
	env, _ := newPreUpgradeEnv(t, resolver.StrategyUsername)
	tok := env.signIn(rsLegacy, rsUserID, "sid-a")
	for _, params := range []url.Values{{}, {"client_id": {rsLegacy}}, {"client_id": {rsLegacy}, "logout_hint": {"alice"}}} {
		if got := env.endSession(http.MethodGet, params); got.status != http.StatusFound {
			t.Errorf("%v: %d", params, got.status)
		}
	}
	if !env.refreshWorks(rsLegacy, tok.refresh) {
		t.Error("tokens were revoked without a hint")
	}
}

// The account is gone: its tokens go when it was recorded, and otherwise signing
// out still completes.
func TestEndSession_DeletedAccount(t *testing.T) {
	for _, recorded := range []bool{true, false} {
		env, _ := newPreUpgradeEnv(t, resolver.StrategyUsername)
		tok := env.signIn(rsLegacy, rsUserID, "sid-a")
		if !recorded {
			env.forgetHints()
		}
		delete(env.identity.users, rsUserID)
		env.logout(tok.id)
		if n, _ := env.storage.rdb.Exists(context.Background(), kRefresh(tok.refresh)).Result(); recorded && n != 0 {
			t.Error("the deleted user's token survived")
		}
		if env.refreshWorks(rsLegacy, tok.refresh) {
			t.Error("a deleted user's token was refreshed")
		}
	}
}
