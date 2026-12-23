package passkey

import (
	"errors"
	"net/http"

	"github.com/imkerbos/mxid/pkg/errcode"
)

// Sentinels. Callers outside the HTTP layer (the login and step-up paths in
// authn) only ever see these through the authn.PasskeyVerifier seam and fold
// every verification failure into their own "wrong second factor" outcome.
var (
	// ErrUnavailable — no relying party can be resolved for this surface.
	// Every ceremony refuses rather than guess an RP ID.
	ErrUnavailable = errors.New("passkeys are not available here")
	// ErrCeremonyInvalid — the ceremony token is unknown, expired, already
	// used, or was begun for another user / session / challenge.
	ErrCeremonyInvalid = errors.New("passkey ceremony invalid or expired")
	// ErrVerifyFailed — the authenticator response did not verify (signature,
	// origin, RP ID, unknown credential, sign-count regression, …). The cause
	// is logged, never returned.
	ErrVerifyFailed = errors.New("passkey verification failed")
	// ErrNoPasskeys — an assertion was asked for a user who holds none.
	ErrNoPasskeys = errors.New("user has no passkeys")
	// ErrLimitReached — the per-user cap.
	ErrLimitReached = errors.New("passkey limit reached")
	// ErrNameInvalid — a name over the length cap.
	ErrNameInvalid = errors.New("passkey name invalid")
	// ErrNotFound — no such passkey for this user.
	ErrNotFound = errors.New("passkey not found")
	// ErrAlreadyRegistered — the credential id is already stored.
	ErrAlreadyRegistered = errors.New("passkey already registered")
	// ErrRPIDInvalid — a passkey_rp_id override that does not fit the portal.
	ErrRPIDInvalid = errors.New("passkey rp id override invalid")
)

func init() {
	errcode.Bind(ErrUnavailable, errcode.Code{HTTP: http.StatusForbidden, Num: errcode.NumPasskeyUnavailable})
	errcode.Bind(ErrCeremonyInvalid, errcode.Code{HTTP: http.StatusBadRequest, Num: errcode.NumPasskeyCeremonyInvalid})
	errcode.Bind(ErrVerifyFailed, errcode.Code{HTTP: http.StatusBadRequest, Num: errcode.NumPasskeyVerifyFailed})
	errcode.Bind(ErrNoPasskeys, errcode.Code{HTTP: http.StatusBadRequest, Num: errcode.NumInputRejected})
	errcode.Bind(ErrLimitReached, errcode.Code{HTTP: http.StatusConflict, Num: errcode.NumPasskeyLimitReached})
	errcode.Bind(ErrNameInvalid, errcode.Code{HTTP: http.StatusBadRequest, Num: errcode.NumInvalidInput})
	errcode.Bind(ErrNotFound, errcode.Code{HTTP: http.StatusNotFound, Num: errcode.NumNotFound})
	errcode.Bind(ErrAlreadyRegistered, errcode.Code{HTTP: http.StatusConflict, Num: errcode.NumConflict})
	errcode.Bind(ErrRPIDInvalid, errcode.Code{HTTP: http.StatusBadRequest, Num: errcode.NumPasskeyRPIDInvalid})
}
