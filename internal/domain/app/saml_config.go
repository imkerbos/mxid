package app

import (
	"github.com/imkerbos/mxid/internal/protocol/saml"
	"github.com/imkerbos/mxid/pkg/errcode"
)

// ErrBadSAMLRelayState rejects a SAML default_relay_state the SSO handler would
// refuse to send. Checked on save so the operator sees why, instead of a portal
// launch silently landing on the SP's home page.
var ErrBadSAMLRelayState = saml.ErrBadDefaultRelayState

func init() {
	errcode.Bind(ErrBadSAMLRelayState, errcode.Code{HTTP: 400, Num: errcode.NumSAMLRelayStateInvalid})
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
	return nil
}
