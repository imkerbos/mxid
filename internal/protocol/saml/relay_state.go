package saml

import (
	"errors"
	"net/url"
	"strings"

	"github.com/imkerbos/mxid/pkg/saferedirect"
)

// MaxDefaultRelayStateLen bounds the configured RelayState. The SAML bindings
// spec caps RelayState at 80 bytes, but the SPs this exists for ignore that:
// an AWS IAM Identity Center shortcut link (account + permission set +
// URL-encoded destination) is well past 80. 2048 fits any of those and keeps
// the auto-submit form small.
const MaxDefaultRelayStateLen = 2048

// ErrBadDefaultRelayState is returned for a default_relay_state that is not an
// absolute https URL within MaxDefaultRelayStateLen.
var ErrBadDefaultRelayState = errors.New("default_relay_state must be an absolute https URL of at most 2048 characters")

// ValidateDefaultRelayState checks an admin-configured default RelayState.
// Empty means "none" and is valid.
//
// MXID never redirects to this value itself: it only travels in the POST form
// to the SP's registered ACS, and the SP decides what to do with it. The checks
// are a floor so a typo or a javascript:/data: value cannot be stored and then
// handed to an SP that does redirect to it. https only: every SP this targets
// is https, and plain http would be a downgrade on a post-login hop.
func ValidateDefaultRelayState(v string) error {
	if v == "" {
		return nil
	}
	if len(v) > MaxDefaultRelayStateLen || strings.TrimSpace(v) != v {
		return ErrBadDefaultRelayState
	}
	if _, err := saferedirect.ValidateShape(v); err != nil {
		return ErrBadDefaultRelayState
	}
	u, err := url.Parse(v)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" {
		return ErrBadDefaultRelayState
	}
	return nil
}

// effectiveRelayState picks the RelayState for an SSO response. An SP-initiated
// flow (requestID set) echoes the SP's own value unchanged, as the bindings spec
// requires, even when that value is empty. Only an IdP-initiated launch that
// carries no RelayState falls back to the configured default — and a default
// that fails validation (stored before the check existed, or written around
// the API) is dropped rather than sent; the boolean reports that so the caller
// can log it.
func effectiveRelayState(cfg *SAMLConfig, requestID, relayState string) (string, bool) {
	if requestID != "" || relayState != "" || cfg == nil || cfg.DefaultRelayState == "" {
		return relayState, true
	}
	if ValidateDefaultRelayState(cfg.DefaultRelayState) != nil {
		return "", false
	}
	return cfg.DefaultRelayState, true
}
