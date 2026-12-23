package passkey

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/imkerbos/mxid/pkg/session"
)

// RPSource supplies the inputs the relying party is derived from. Every value
// is server-side configuration (settings with boot-config fallback); nothing
// here may come from the request, because the RP ID decides which origin a
// credential is bound to and Host / X-Forwarded-* are attacker-controlled.
type RPSource struct {
	// PortalURL is the effective portal base URL.
	PortalURL func(ctx context.Context) string
	// ConsoleURL is the effective console base URL.
	ConsoleURL func(ctx context.Context) string
	// Override is the admin's optional passkey_rp_id; "" means "the portal host".
	Override func(ctx context.Context) string
}

// RP is the relying party a ceremony in one namespace runs under.
type RP struct {
	ID      string
	Origins []string
}

// rpDisplayName is shown by the authenticator next to the account name. A
// constant, matching the TOTP issuer label, so it never reflects input.
const rpDisplayName = "MXID"

// Resolve returns the relying party for a namespace, or ErrUnavailable. It is
// re-evaluated on every ceremony so a settings change takes effect at once and
// a stored override that no longer fits the portal host fails closed.
func (s RPSource) Resolve(ctx context.Context, namespace string) (RP, error) {
	if s.PortalURL == nil {
		return RP{}, ErrUnavailable
	}
	portalOrigin, portalHost, err := parseOrigin(s.PortalURL(ctx))
	if err != nil {
		return RP{}, ErrUnavailable
	}
	rpID := portalHost
	if s.Override != nil {
		if o := s.Override(ctx); o != "" {
			if err := ValidateRPIDOverride(o, portalHost); err != nil {
				return RP{}, ErrUnavailable
			}
			rpID = o
		}
	}
	if protocol.ValidateRPID(rpID) != nil {
		return RP{}, ErrUnavailable
	}

	switch namespace {
	case session.NamespacePortal:
		return RP{ID: rpID, Origins: []string{portalOrigin}}, nil
	case session.NamespaceConsole:
		if s.ConsoleURL == nil {
			return RP{}, ErrUnavailable
		}
		consoleOrigin, consoleHost, err := parseOrigin(s.ConsoleURL(ctx))
		if err != nil || !withinRPID(consoleHost, rpID) {
			// A credential is scoped to the RP ID; a console outside it can
			// never present one, so offering the ceremony would only fail later.
			return RP{}, ErrUnavailable
		}
		return RP{ID: rpID, Origins: []string{consoleOrigin}}, nil
	default:
		return RP{}, ErrUnavailable
	}
}

// parseOrigin reduces a configured base URL to its origin and host. https only,
// plus http on the literal host "localhost": browsers treat that as a secure
// context, and the codebase already special-cases it the same way for loopback
// redirect URIs (oidcop cimd, saml). 127.0.0.1 is excluded because an IP
// address is never a valid RP ID.
//
// The origin is the exact string a browser serializes: a non-ASCII host is
// converted to its A-label (punycode) form, because that is what the browser
// puts in clientDataJSON.origin and what it compares the RP ID against, and the
// scheme's default port is dropped (https://host:443 is sent as https://host).
// A host that does not convert is unusable, not passed through.
func parseOrigin(raw string) (origin, host string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errNoOrigin
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return "", "", errNoOrigin
	}
	host, err = idna.Lookup.ToASCII(u.Hostname())
	if err != nil || host == "" {
		return "", "", errNoOrigin
	}
	host = strings.ToLower(host)
	scheme := strings.ToLower(u.Scheme)
	defaultPort := ""
	switch scheme {
	case "https":
		defaultPort = "443"
	case "http":
		if host != "localhost" {
			return "", "", errNoOrigin
		}
		defaultPort = "80"
	default:
		return "", "", errNoOrigin
	}
	hostPort := host
	if p := u.Port(); p != "" && p != defaultPort {
		hostPort = net.JoinHostPort(host, p)
	}
	return scheme + "://" + hostPort, host, nil
}

var errNoOrigin = errors.New("passkey: no usable origin")

// withinRPID reports whether host is the RP ID itself or a subdomain of it, on
// a label boundary (so "evilexample.com" is not within "example.com").
func withinRPID(host, rpID string) bool {
	return host == rpID || strings.HasSuffix(host, "."+rpID)
}

// ValidateRPIDOverride checks an admin-supplied passkey_rp_id against the
// portal host. Empty is valid (no override). Otherwise it must be a bare,
// lowercase ASCII host name (an IDN in its A-label form) — no scheme, port,
// path or wildcard — equal to the portal host or a parent domain of it on a
// dot boundary. A parent that is a public suffix ("com", "co.uk", "github.io",
// per the public-suffix list, ICANN and private sections alike) is refused:
// browsers reject such an RP ID, and every ceremony would fail. The portal
// host itself is always accepted, which keeps a single-label "localhost"
// usable for development.
func ValidateRPIDOverride(override, portalHost string) error {
	if override == "" {
		return nil
	}
	if override != strings.ToLower(override) || strings.TrimSpace(override) != override {
		return ErrRPIDInvalid
	}
	if len(override) > 253 || strings.HasPrefix(override, ".") || strings.HasSuffix(override, ".") || strings.Contains(override, "..") {
		return ErrRPIDInvalid
	}
	for _, r := range override {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '.':
		default:
			return ErrRPIDInvalid
		}
	}
	if protocol.ValidateRPID(override) != nil {
		return ErrRPIDInvalid
	}
	portalHost = strings.ToLower(portalHost)
	if portalHost == "" {
		return ErrRPIDInvalid
	}
	if override == portalHost {
		return nil
	}
	if !strings.Contains(override, ".") {
		return ErrRPIDInvalid
	}
	if !strings.HasSuffix(portalHost, "."+override) {
		return ErrRPIDInvalid
	}
	if suffix, _ := publicsuffix.PublicSuffix(override); suffix == override {
		return ErrRPIDInvalid
	}
	return nil
}

// PortalHost extracts the host the override is validated against, from the
// same effective portal URL Resolve uses. "" when the portal URL is unusable.
func PortalHost(portalURL string) string {
	_, host, err := parseOrigin(portalURL)
	if err != nil {
		return ""
	}
	return host
}
