// Package resourceid validates OAuth 2.0 resource identifiers (RFC 8707 §2).
// Shared by registration (console) and issuance (OIDC engine), so a resource
// that could never be requested cannot be registered.
package resourceid

import (
	"net/url"
	"strings"
)

// MaxLen bounds an identifier. Generous for any real URI; it also keeps an
// attacker-supplied value from bloating an audit row.
const MaxLen = 512

// Valid reports whether s is an absolute http(s) URI with a host and no
// fragment. Only http(s): a resource server is something clients send HTTP
// requests to, and anything else as an `aud` is almost certainly a mistake.
func Valid(s string) bool {
	if s == "" || len(s) > MaxLen || strings.Contains(s, "#") {
		return false
	}
	if strings.TrimSpace(s) != s || strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || !u.IsAbs() || u.Host == "" || u.User != nil {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http"
}

// Bounds for a resource-bound access token's lifetime, in seconds. The ceiling
// is low on purpose: a resource server verifies these tokens locally, so
// nothing the IdP does — disable the user, revoke, offboard — reaches a token
// already issued.
const (
	TokenLifetimeMin     = 60
	TokenLifetimeMax     = 600
	TokenLifetimeDefault = 300
)

// ValidTokenLifetime reports whether seconds is an acceptable explicit
// lifetime. 0 means "use the default".
func ValidTokenLifetime(seconds int) bool {
	return seconds == 0 || (seconds >= TokenLifetimeMin && seconds <= TokenLifetimeMax)
}

// Canonical lowercases the scheme and host of a valid identifier and leaves
// the rest byte for byte. Both are case-insensitive (RFC 3986 §3.1, §3.2.2)
// and the MCP authorization spec asks servers to accept them in either case;
// the path is not, so it is never touched. An invalid s comes back unchanged.
func Canonical(s string) string {
	if !Valid(s) {
		return s
	}
	i := strings.Index(s, "://")
	if i < 0 {
		return s
	}
	rest := s[i+3:]
	end := strings.IndexAny(rest, "/?")
	if end < 0 {
		end = len(rest)
	}
	return strings.ToLower(s[:i]) + "://" + strings.ToLower(rest[:end]) + rest[end:]
}

// Equal reports whether a and b name the same resource.
func Equal(a, b string) bool { return Canonical(a) == Canonical(b) }
