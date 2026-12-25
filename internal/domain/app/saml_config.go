package app

import (
	"encoding/json"
	"errors"
	"maps"
	"math"
	"strings"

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

// ErrSAMLEncryptNeedsCert rejects encrypt_assertion without an sp_cert: there is
// no key to encrypt to, and the assertion would silently go out in the clear.
var ErrSAMLEncryptNeedsCert = errors.New("encrypt_assertion needs sp_cert")

// ErrBadSAMLSPCert rejects an sp_cert that is not a string holding an X.509
// certificate. The SSO and logout handlers could not use it.
var ErrBadSAMLSPCert = errors.New("sp_cert is not a certificate")

// ErrBadSAMLEncryptAssertion rejects an encrypt_assertion that is not a boolean.
// Sign-in refuses such a value.
var ErrBadSAMLEncryptAssertion = errors.New("encrypt_assertion must be true or false")

// ErrSAMLEncryptNeedsRSA rejects encrypt_assertion with an sp_cert that cannot
// encrypt: only RSA keys can. Sign-in would refuse it.
var ErrSAMLEncryptNeedsRSA = errors.New("encrypt_assertion needs an sp_cert with an RSA key")

func init() {
	// The generic code: there is no localized one for these.
	for _, err := range []error{ErrBadSAMLSPCert, ErrBadSAMLEncryptAssertion, ErrSAMLEncryptNeedsRSA} {
		errcode.Bind(err, errcode.Code{HTTP: 400, Num: errcode.NumInvalidInput})
	}
	errcode.Bind(ErrSAMLEncryptNeedsCert, errcode.Code{HTTP: 400, Num: errcode.NumSAMLEncryptNeedsCert})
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
	cert, isString := cfg["sp_cert"].(string)
	if cfg["sp_cert"] != nil && !isString {
		return ErrBadSAMLSPCert
	}
	encrypt, isBool := cfg["encrypt_assertion"].(bool)
	if cfg["encrypt_assertion"] != nil && !isBool {
		return ErrBadSAMLEncryptAssertion
	}
	// Checked on the whole document: every caller passes the config as it will
	// be stored, so clearing sp_cert while encryption is on is caught too.
	if encrypt && strings.TrimSpace(cert) == "" {
		return ErrSAMLEncryptNeedsCert
	}
	if cert != "" && saml.ValidateSPCert(cert) != nil {
		return ErrBadSAMLSPCert
	}
	if encrypt && saml.ValidateEncryptionCert(cert) != nil {
		return ErrSAMLEncryptNeedsRSA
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
