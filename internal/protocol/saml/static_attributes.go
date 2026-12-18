package saml

import (
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Bounds for static_attributes: fixed name/value pairs an app adds to every
// assertion, for SP settings that are constants rather than user data (AWS IAM
// reads its session length from one). Lengths are in bytes.
const (
	MaxStaticAttributes        = 20
	MaxStaticAttributeNameLen  = 256
	MaxStaticAttributeValueLen = 1024
)

// ErrBadStaticAttributes is returned for a static_attributes map the SSO handler
// would not emit as configured.
var ErrBadStaticAttributes = errors.New("static_attributes: at most 20 entries, names 1-256 and values 1-1024 bytes, no control characters, no name already sent by the app")

// reservedAttributeNames are the attribute names the handler emits besides the
// mapped ones (see processSSO). A static attribute may not reuse them, or the
// assertion would carry two attributes of one name.
var reservedAttributeNames = []string{"tenant_code", "username"}

// emittedAttributeNames lists every attribute name cfg makes the handler emit
// apart from its static attributes.
func emittedAttributeNames(cfg *SAMLConfig) map[string]bool {
	names := make(map[string]bool, len(cfg.AttributeMapping)+len(reservedAttributeNames)+2)
	for _, n := range cfg.AttributeMapping {
		names[n] = true
	}
	for _, n := range reservedAttributeNames {
		names[n] = true
	}
	roleAttr := cfg.RoleAttribute
	if roleAttr == "" {
		roleAttr = "roles"
	}
	names[roleAttr] = true
	if cfg.GroupAttribute != "" {
		names[cfg.GroupAttribute] = true
	}
	return names
}

// ValidateStaticAttributes checks cfg.StaticAttributes against the bounds above
// and against the other attribute names cfg emits. cfg must be the effective
// config: defaults with the stored protocol_config applied over them.
func ValidateStaticAttributes(cfg *SAMLConfig) error {
	if len(cfg.StaticAttributes) > MaxStaticAttributes {
		return ErrBadStaticAttributes
	}
	taken := emittedAttributeNames(cfg)
	for name, value := range cfg.StaticAttributes {
		if !validStaticText(name, MaxStaticAttributeNameLen) || !validStaticText(value, MaxStaticAttributeValueLen) {
			return ErrBadStaticAttributes
		}
		if taken[name] {
			return ErrBadStaticAttributes
		}
	}
	return nil
}

// validStaticText reports whether s is non-empty, at most maxLen bytes, valid
// UTF-8, free of control characters and of surrounding whitespace.
func validStaticText(s string, maxLen int) bool {
	if s == "" || len(s) > maxLen || !utf8.ValidString(s) {
		return false
	}
	if strings.TrimSpace(s) != s {
		return false
	}
	return strings.IndexFunc(s, unicode.IsControl) < 0
}

// staticAttributePairs returns the static attributes to emit, in a stable
// order. It re-applies the save-time rules, so a value stored before they
// existed, or one that a later mapping change made collide, is dropped rather
// than sent.
func staticAttributePairs(cfg *SAMLConfig) [][2]string {
	if len(cfg.StaticAttributes) == 0 {
		return nil
	}
	taken := emittedAttributeNames(cfg)
	names := make([]string, 0, len(cfg.StaticAttributes))
	for name := range cfg.StaticAttributes {
		names = append(names, name)
	}
	slices.Sort(names)
	out := make([][2]string, 0, min(len(names), MaxStaticAttributes))
	for _, name := range names {
		if len(out) == MaxStaticAttributes {
			break
		}
		value := cfg.StaticAttributes[name]
		if taken[name] || !validStaticText(name, MaxStaticAttributeNameLen) || !validStaticText(value, MaxStaticAttributeValueLen) {
			continue
		}
		out = append(out, [2]string{name, value})
	}
	return out
}
