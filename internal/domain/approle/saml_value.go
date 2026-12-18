package approle

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxSAMLValueLen bounds AppRole.SAMLValue, in bytes; it matches the column.
// An AWS IAM "<role ARN>,<provider ARN>" pair is well under it even with a
// long role path.
const MaxSAMLValueLen = 1024

// normalizeSAMLValue trims an admin-supplied SAML role value and checks it.
// An empty result means "no override" and is stored as NULL, so the role falls
// back to emitting its code. Control characters are refused: the value is
// copied verbatim into a signed assertion an SP parses.
func normalizeSAMLValue(raw string) (*string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return nil, nil
	}
	if len(v) > MaxSAMLValueLen {
		return nil, fmt.Errorf("%w: saml_value longer than %d bytes", ErrInvalidRole, MaxSAMLValueLen)
	}
	if !utf8.ValidString(v) {
		return nil, fmt.Errorf("%w: saml_value is not valid UTF-8", ErrInvalidRole)
	}
	if strings.IndexFunc(v, unicode.IsControl) >= 0 {
		return nil, fmt.Errorf("%w: saml_value contains a control character", ErrInvalidRole)
	}
	return &v, nil
}

// derefString renders an optional value for an audit record ("" when unset).
func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
