package ssoflow

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/redis/go-redis/v9"
)

const logoutKeyPrefix = "ssologout:"

// LogoutConfirmStore holds the one-time tokens that prove a sign-out was
// confirmed on our own page.
//
// Tokens are stored under the session they belong to, one each: minting cannot
// fill Redis, and a token is only ever compared with its own session's.
type LogoutConfirmStore struct {
	rdb *redis.Client
}

// NewLogoutConfirmStore builds a store over the shared Redis client.
func NewLogoutConfirmStore(rdb *redis.Client) *LogoutConfirmStore {
	return &LogoutConfirmStore{rdb: rdb}
}

// Issue mints the session's token, replacing one not used yet.
func (s *LogoutConfirmStore) Issue(ctx context.Context, sessionID string) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("ssoflow: generate logout token: %w", err)
	}
	token := hex.EncodeToString(b)
	if err := s.rdb.Set(ctx, logoutKeyPrefix+sessionID, token, defaultTTL).Err(); err != nil {
		return "", fmt.Errorf("ssoflow: store logout token: %w", err)
	}
	return token, nil
}

// Consume reports whether token is the session's, and spends the stored one
// either way, so it cannot be guessed at. An error means it could not be
// checked: the caller must not sign the user out.
func (s *LogoutConfirmStore) Consume(ctx context.Context, sessionID, token string) (bool, error) {
	if token == "" || sessionID == "" {
		return false, nil
	}
	want, err := s.rdb.GetDel(ctx, logoutKeyPrefix+sessionID).Result()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("ssoflow: consume logout token: %w", err)
	}
	return subtle.ConstantTimeCompare([]byte(want), []byte(token)) == 1, nil
}
