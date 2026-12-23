package passkey

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/redis/go-redis/v9"

	"github.com/imkerbos/mxid/internal/domain/authn"
	"github.com/imkerbos/mxid/pkg/crypto"
)

// Ceremony kinds. A token minted for one kind is never accepted for another.
const (
	KindRegister = "register"
	KindLogin    = "login"
	// KindFederatedMFA answers the MFA step of a parked federated login, and
	// KindFederatedLink proves ownership of the account a federated identity
	// is about to be linked to. Their own kinds, so a ceremony begun for the
	// local login MFA step or a step-up can never finish either (and back).
	KindFederatedMFA  = authn.PasskeyPurposeFederatedMFA
	KindFederatedLink = authn.PasskeyPurposeFederatedLink
)

const (
	ceremonyPrefix = "mxid:passkey:ceremony:"
	// latestPrefix keys the one live ceremony per (kind, binding). A begin
	// call replaces the previous ceremony for the same binding, so repeated
	// begins cannot pile up records: one session (or one MFA challenge) holds
	// at most one ceremony per kind at a time.
	latestPrefix = "mxid:passkey:ceremony-latest:"
	// CeremonyTTL bounds how long a begun ceremony can be finished. It matches
	// the login MFA challenge's lifetime, and the library's own session expiry
	// is set to the same value as a second, independent check.
	CeremonyTTL   = 5 * time.Minute
	ceremonyBytes = 32
)

// ceremonyState is what a begin call leaves behind. It is bound to everything
// the finish call must agree with: the ceremony kind, the namespace, the user,
// and an opaque binding (a hash of the session id or the MFA challenge token).
// None of these is ever taken from the finish request body.
type ceremonyState struct {
	Kind      string               `json:"kind"`
	Namespace string               `json:"namespace"`
	UserID    int64                `json:"user_id"`
	Binding   []byte               `json:"binding"`
	RPID      string               `json:"rp_id"`
	Session   webauthn.SessionData `json:"session"`
}

// bindingHash keeps the bearer value (a session id or challenge token) out of
// the ceremony record itself.
func bindingHash(binding string) []byte {
	sum := sha256.Sum256([]byte(binding))
	return sum[:]
}

type ceremonyStore struct{ rdb *redis.Client }

// putScript stores the new ceremony, points the binding at it and deletes the
// ceremony the binding pointed at before, in one step, so two concurrent begins
// for the same binding still leave only one of them live.
// KEYS[1] new ceremony key, KEYS[2] binding pointer key.
// ARGV[1] state, ARGV[2] TTL in ms, ARGV[3] ceremony key prefix, ARGV[4] token.
var putScript = redis.NewScript(`
local prev = redis.call('GET', KEYS[2])
if prev then redis.call('DEL', ARGV[3] .. prev) end
redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2])
redis.call('SET', KEYS[2], ARGV[4], 'PX', ARGV[2])
return 1
`)

// put stores the state under a fresh unguessable token, invalidating any
// earlier ceremony of the same kind for the same binding.
func (s ceremonyStore) put(ctx context.Context, st *ceremonyState) (string, error) {
	token, err := crypto.GenerateBase62(ceremonyBytes)
	if err != nil {
		return "", fmt.Errorf("generate ceremony token: %w", err)
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return "", fmt.Errorf("marshal ceremony: %w", err)
	}
	keys := []string{ceremonyPrefix + token, latestKey(st.Kind, st.Binding)}
	if err := putScript.Run(ctx, s.rdb, keys, raw, CeremonyTTL.Milliseconds(), ceremonyPrefix, token).Err(); err != nil {
		return "", fmt.Errorf("store ceremony: %w", err)
	}
	return token, nil
}

// latestKey names the per-binding pointer. The binding is already a hash, so
// the bearer value it came from never appears in a key name.
func latestKey(kind string, binding []byte) string {
	return latestPrefix + kind + ":" + hex.EncodeToString(binding)
}

// take atomically reads and deletes the state, then checks it was begun for
// this kind / namespace / user / binding. Single use regardless of outcome: a
// mismatched or failed finish has spent the ceremony.
func (s ceremonyStore) take(ctx context.Context, token, kind, namespace string, userID int64, binding string) (*ceremonyState, error) {
	if token == "" || len(token) > 128 {
		return nil, ErrCeremonyInvalid
	}
	raw, err := s.rdb.GetDel(ctx, ceremonyPrefix+token).Result()
	if errors.Is(err, redis.Nil) {
		return nil, ErrCeremonyInvalid
	}
	if err != nil {
		// A store outage is not the user's wrong answer: surface it as an
		// internal error so it is not counted on the MFA limiter.
		return nil, fmt.Errorf("load ceremony: %w", err)
	}
	var st ceremonyState
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return nil, ErrCeremonyInvalid
	}
	if st.Kind != kind || st.Namespace != namespace || st.UserID != userID ||
		subtle.ConstantTimeCompare(st.Binding, bindingHash(binding)) != 1 {
		return nil, ErrCeremonyInvalid
	}
	return &st, nil
}
