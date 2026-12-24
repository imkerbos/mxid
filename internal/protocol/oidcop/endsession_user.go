package oidcop

// Whose tokens an end-session request ends. Tokens are indexed by internal user
// id, while an id_token_hint names the user by whatever the app's
// subject_strategy put in `sub`, and that is not an identity to act on: a
// username or address can move to another user, and the strategy can change. So
// the user behind an id_token is recorded when it is issued. Only a hint with no
// record is resolved through its `sub`.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"

	"github.com/redis/go-redis/v9"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/imkerbos/mxid/internal/protocol/resolver"
)

// SubjectUsers finds the live users of a tenant by the names a `sub` can carry,
// ignoring case. Several can match.
type SubjectUsers interface {
	UserIDsByUsername(ctx context.Context, tenantID int64, username string) ([]int64, error)
	UserIDsByEmail(ctx context.Context, tenantID int64, email string) ([]int64, error)
}

// WithSubjectUsers enables resolving a hint through its `sub`. sharedTenantID is
// the tenant searched for an app that belongs to none. Without it, signing out
// with an unrecorded hint is an error for the strategies that need a lookup.
func (s *Storage) WithSubjectUsers(users SubjectUsers, tenants resolver.TenantResolver, sharedTenantID int64) *Storage {
	s.subjectUsers = users
	s.subjectTenants = tenants
	s.sharedTenantID = sharedTenantID
	return s
}

var _ op.CanTerminateSessionFromRequest = (*Storage)(nil)

// TerminateSessionFromRequest is what op calls for end-session, in place of
// TerminateSession, which takes the internal user id. The client is the one the
// verified hint was issued to. Without a hint nothing is ended.
func (s *Storage) TerminateSessionFromRequest(ctx context.Context, req *op.EndSessionRequest) (string, error) {
	if req.IDTokenHintClaims == nil || req.ClientID == "" {
		return req.RedirectURI, nil
	}
	userID, err := s.userOfHint(ctx, req.ClientID, req.IDTokenHintClaims)
	if err == nil && userID != "" {
		err = s.TerminateSession(ctx, userID, req.ClientID)
	}
	if err != nil {
		// The tokens may still work, so this must not look like a sign-out.
		return "", oidc.ErrServerError().WithDescription("error terminating session").WithParent(err)
	}
	return req.RedirectURI, nil
}

// kHintUser identifies one login of one subject at one client by claims its
// id_tokens carry, and keep across refreshes.
func kHintUser(clientID, sub, sid string, authTime oidc.Time) string {
	h := sha256.Sum256(fmt.Appendf(nil, "%q %q %q %d", clientID, sub, sid, authTime))
	return "oidc:hintuser:" + hex.EncodeToString(h[:])
}

// recordHintUser remembers the user behind the id_token being issued. Every
// refresh reissues one, so the record outlives the login's refresh tokens.
func (s *Storage) recordHintUser(ctx context.Context, info *oidc.UserInfo, request op.IDTokenRequest) error {
	if info.Subject == "" || request.GetSubject() == "" {
		return nil
	}
	sid, _ := info.Claims["sid"].(string)
	key := kHintUser(request.GetClientID(), info.Subject, sid, oidc.FromTime(request.GetAuthTime()))
	return s.rdb.Set(ctx, key, request.GetSubject(), s.cfg.RefreshTokenLifetime).Err()
}

// userOfHint returns the internal id of the user a verified hint was issued to,
// or "" when it cannot be told.
func (s *Storage) userOfHint(ctx context.Context, clientID string, hint *oidc.IDTokenClaims) (string, error) {
	userID, err := s.rdb.Get(ctx, kHintUser(clientID, hint.Subject, hint.SessionID, hint.AuthTime)).Result()
	if err == nil {
		return userID, nil
	}
	if !errors.Is(err, redis.Nil) {
		return "", err
	}
	userID, candidates, err := s.userOfSubject(ctx, clientID, hint)
	if err == nil && userID == "" {
		slog.WarnContext(ctx, "oidc end-session: the user behind the id_token_hint could not be established, no token was revoked",
			"client_id", clientID, "candidate_user_ids", candidates)
	}
	return userID, err
}

// userOfSubject resolves a hint issued before users were recorded, or whose
// record has expired. A name only suggests candidates.
func (s *Storage) userOfSubject(ctx context.Context, clientID string, hint *oidc.IDTokenClaims) (string, []int64, error) {
	client, err := s.clients.ClientByID(ctx, clientID)
	if err != nil {
		return "", nil, err
	}
	oc, ok := client.(*oidcClient)
	if !ok {
		return "", nil, fmt.Errorf("client %s has no app", clientID)
	}
	// The id itself: persistent_id, and what the claims fall back to when the
	// strategy has no value for a user.
	id, idErr := strconv.ParseInt(hint.Subject, 10, 64)

	var candidates []int64
	switch oc.app.SubjectStrategy {
	case resolver.StrategyPersistentID:
		if idErr != nil {
			return "", nil, nil
		}
		return strconv.FormatInt(id, 10), nil, nil
	case resolver.StrategyPairwise:
		userID, err := s.userOfPairwise(ctx, clientID, hint.Subject)
		return userID, nil, err
	default:
		candidates, err = s.usersNamed(ctx, oc.app, hint.Subject)
		if err != nil {
			return "", nil, err
		}
	}
	if idErr == nil {
		candidates = append(candidates, id)
	}

	var owners []string
	for _, c := range candidates {
		userID := strconv.FormatInt(c, 10)
		owns, err := s.holdsLogin(ctx, userID, clientID, hint)
		if err != nil {
			return "", nil, err
		}
		if owns {
			owners = append(owners, userID)
		}
	}
	if len(owners) != 1 {
		return "", candidates, nil
	}
	return owners[0], candidates, nil
}

// usersNamed is the inverse of resolver.ResolveSubject for the strategies that
// name the user.
func (s *Storage) usersNamed(ctx context.Context, app *resolver.AppConfig, sub string) ([]int64, error) {
	if s.subjectUsers == nil || s.subjectTenants == nil {
		return nil, errors.New("subject lookup is not configured")
	}
	tenantID := app.TenantID
	if tenantID == 0 {
		tenantID = s.sharedTenantID
	}
	switch app.SubjectStrategy {
	case resolver.StrategyEmail:
		ids, err := s.subjectUsers.UserIDsByEmail(ctx, tenantID, sub)
		if err != nil {
			return nil, err
		}
		if len(ids) > 1 {
			return nil, fmt.Errorf("several users hold the address the hint names: user ids %v", ids)
		}
		return ids, nil
	case resolver.StrategyUsernameSuffixed:
		code, err := s.subjectTenants.GetTenantCode(ctx, tenantID)
		if err != nil {
			return nil, fmt.Errorf("resolve tenant code: %w", err)
		}
		if code != "" {
			sub = strings.TrimSuffix(sub, "@"+code)
		}
	}
	return s.subjectUsers.UserIDsByUsername(ctx, tenantID, sub)
}

// holdsLogin reports whether the user holds a refresh token of the very login
// the hint came from. A username or address may have changed hands since the
// hint was issued; the login has not.
func (s *Storage) holdsLogin(ctx context.Context, userID, clientID string, hint *oidc.IDTokenClaims) (bool, error) {
	members, err := s.rdb.SMembers(ctx, kUserTok(userID, clientID)).Result()
	if err != nil {
		return false, err
	}
	keys := slices.DeleteFunc(members, func(k string) bool { return !strings.HasPrefix(k, kRefresh("")) })
	if len(keys) == 0 {
		return false, nil
	}
	// In one round trip: the index also lists every rotated-away token.
	values, err := s.rdb.MGet(ctx, keys...).Result()
	if err != nil {
		return false, err
	}
	for _, v := range values {
		raw, ok := v.(string)
		if !ok {
			continue // gone
		}
		var rt refreshToken
		if err := json.Unmarshal([]byte(raw), &rt); err != nil {
			return false, err
		}
		if rt.SessionID == hint.SessionID && oidc.FromTime(rt.AuthTime) == hint.AuthTime {
			return true, nil
		}
	}
	return false, nil
}

// userOfPairwise finds the holder of a pairwise subject, which cannot be
// inverted, among the users holding tokens of this client: nobody else has
// anything to revoke.
func (s *Storage) userOfPairwise(ctx context.Context, clientID, sub string) (string, error) {
	iter := s.rdb.SScan(ctx, kClientUsers(clientID), 0, "", 500).Iterator()
	for member := range iter.Vals(ctx) {
		id, err := strconv.ParseInt(member, 10, 64)
		if err != nil {
			continue // the client itself (client_credentials)
		}
		out, err := resolver.ResolveSubject(ctx, resolver.StrategyPairwise, resolver.SubjectInput{UserID: id, ClientID: clientID})
		if err != nil {
			return "", err
		}
		if out.Subject == sub {
			return member, nil
		}
	}
	return "", iter.Err()
}
