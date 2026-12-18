package app

import (
	"encoding/json"
	"maps"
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

// ErrBadSAMLStaticAttributes rejects a static_attributes map the SSO handler
// would not send as saved: too many entries, an over-long or malformed name or
// value, or a name the app already sends for a mapped attribute, roles or groups.
var ErrBadSAMLStaticAttributes = saml.ErrBadStaticAttributes

func init() {
	errcode.Bind(ErrBadSAMLRelayState, errcode.Code{HTTP: 400, Num: errcode.NumSAMLRelayStateInvalid})
	errcode.Bind(ErrBadSAMLSessionTTL, errcode.Code{HTTP: 400, Num: errcode.NumSAMLSessionTTLInvalid})
	errcode.Bind(ErrBadSAMLStaticAttributes, errcode.Code{HTTP: 400, Num: errcode.NumSAMLStaticAttributesInvalid})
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
	if v, ok := cfg["static_attributes"]; ok && v != nil {
		if err := validateSAMLStaticAttributes(cfg); err != nil {
			return err
		}
	}
	return nil
}

// validateSAMLStaticAttributes checks static_attributes against the config as
// the SSO handler will read it — defaults with cfg applied over them — since a
// collision depends on the attribute mapping and role / group names too. Only
// the keys involved are decoded, so an unrelated malformed key does not turn
// into a static_attributes refusal.
func validateSAMLStaticAttributes(cfg map[string]any) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return ErrBadSAMLStaticAttributes
	}
	var keys struct {
		AttributeMapping map[string]string `json:"attribute_mapping"`
		RoleAttribute    *string           `json:"role_attribute"`
		GroupAttribute   *string           `json:"group_attribute"`
		StaticAttributes map[string]string `json:"static_attributes"`
	}
	if err := json.Unmarshal(raw, &keys); err != nil {
		return ErrBadSAMLStaticAttributes
	}
	eff := saml.Defaults()
	// Merged into the defaults, as the handler's json.Unmarshal into Defaults()
	// does: a stored mapping adds to or overrides the built-in entries.
	maps.Copy(eff.AttributeMapping, keys.AttributeMapping)
	if keys.RoleAttribute != nil {
		eff.RoleAttribute = *keys.RoleAttribute
	}
	if keys.GroupAttribute != nil {
		eff.GroupAttribute = *keys.GroupAttribute
	}
	eff.StaticAttributes = keys.StaticAttributes
	if err := saml.ValidateStaticAttributes(eff); err != nil {
		return ErrBadSAMLStaticAttributes
	}
	return nil
}
