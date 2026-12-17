package app

import (
	"math"

	"github.com/imkerbos/mxid/internal/protocol/saml"
	"github.com/imkerbos/mxid/pkg/errcode"
)

// ErrBadSAMLRelayState rejects a SAML default_relay_state the SSO handler would
// refuse to send. Checked on save so the operator sees why, instead of a portal
// launch silently landing on the SP's home page.
var ErrBadSAMLRelayState = saml.ErrBadDefaultRelayState

// ErrBadSAMLSessionTTL rejects a session_ttl outside 0 or 300-7776000 seconds.
// It becomes SessionNotOnOrAfter, so a stray value signs users out of the SP.
var ErrBadSAMLSessionTTL = saml.ErrBadSessionTTL

func init() {
	errcode.Bind(ErrBadSAMLRelayState, errcode.Code{HTTP: 400, Num: errcode.NumSAMLRelayStateInvalid})
	errcode.Bind(ErrBadSAMLSessionTTL, errcode.Code{HTTP: 400, Num: errcode.NumSAMLSessionTTLInvalid})
}

// validateSAMLConfig checks the SAML protocol_config keys that have a save-time
// rule. A nil value is a key being removed and is always allowed.
func validateSAMLConfig(protocol string, cfg map[string]any) error {
	if protocol != ProtocolSAML || cfg == nil {
		return nil
	}
	if v, ok := cfg["default_relay_state"]; ok && v != nil {
		s, isString := v.(string)
		if !isString {
			return ErrBadSAMLRelayState
		}
		if err := saml.ValidateDefaultRelayState(s); err != nil {
			return ErrBadSAMLRelayState
		}
	}
	if v, ok := cfg["session_ttl"]; ok && v != nil {
		n, isNum := v.(float64)
		// Range-checked as a float first: converting an out-of-range float to int
		// is implementation-defined in Go, so int(n) alone is not a safe check.
		if !isNum || n != math.Trunc(n) || n < 0 || n > saml.MaxSessionTTL {
			return ErrBadSAMLSessionTTL
		}
		if err := saml.ValidateSessionTTL(int(n)); err != nil {
			return ErrBadSAMLSessionTTL
		}
	}
	return nil
}
