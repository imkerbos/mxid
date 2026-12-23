// Package urlswap provides the localhost-host swap used by every
// protocol handler when emitting user-facing redirects.
//
// The problem it solves: ops configures canonical URLs (issuer / portal /
// console) in either config.yaml or the runtime ExternalURLs setting.
// In dev and LAN-IP scenarios that canonical value is often
// "localhost:<port>" — useless to a browser on another host.
//
// SwapLocalhostHost takes the configured base URL and the inbound request
// Host header. When the configured host is localhost or a loopback address AND
// the inbound request arrived via a different host, it rewrites the base URL
// to use the inbound host (preserving the configured port — portal SPA
// usually runs on a different port than the backend in dev).
//
// The Host header is the client's to choose, so the swap only ever happens in
// development: it is off until startup turns it on (AllowLocalhostSwap).
package urlswap

import (
	"context"
	"net"
	"net/url"
	"strings"
	"sync/atomic"

	"github.com/imkerbos/mxid/pkg/saferedirect"
)

// swapAllowed is off by default, so that a startup path that forgets the switch
// loses a development convenience and not a protection.
var swapAllowed atomic.Bool

// AllowLocalhostSwap switches the swap on or off for the process. Called once
// at startup, with true only outside release mode. Off also covers localhost
// values that were stored before the settings refused them.
func AllowLocalhostSwap(allow bool) { swapAllowed.Store(allow) }

// URLs groups the externally-reachable base URLs every protocol handler
// needs to construct redirects + metadata. Any field may be empty; the
// caller is expected to fall through to a static config value.
type URLs struct {
	Issuer  string
	Portal  string
	Console string
}

// Provider returns the runtime URLs. nil = no admin overrides; callers
// stick with the config defaults. Implementations are expected to read
// the ExternalURLs setting (which the admin can change at runtime) and
// merge with bootstrap config (where unset).
type Provider func(ctx context.Context) URLs

// Resolve merges admin-configured URLs (provider, if non-nil) with
// static defaults, then, in development, swaps localhost hosts to the inbound
// request host. Use this from every protocol handler that emits a user-facing
// redirect or builds discovery metadata.
//
// reqHost is the inbound Request.Host (may be empty for non-HTTP callers
// like a CLI building metadata; swap is then a no-op).
func Resolve(ctx context.Context, provider Provider, defaults URLs, reqHost string) URLs {
	out := defaults
	if provider != nil {
		p := provider(ctx)
		if p.Issuer != "" {
			out.Issuer = p.Issuer
		}
		if p.Portal != "" {
			out.Portal = p.Portal
		}
		if p.Console != "" {
			out.Console = p.Console
		}
	}
	out.Issuer = SwapLocalhostHost(out.Issuer, reqHost)
	out.Portal = SwapLocalhostHost(out.Portal, reqHost)
	out.Console = SwapLocalhostHost(out.Console, reqHost)
	return out
}

// PortalHome returns the configured portal root, where a protocol logout lands
// when it has no accepted address to go to. An unset portal falls back to the
// issuer (single-domain deploy). Unlike Resolve it takes no request host: a
// logout landing must not follow a header the client controls. ok is false when
// no usable base is configured; the caller must then not redirect.
func PortalHome(ctx context.Context, provider Provider, defaults URLs) (home string, ok bool) {
	urls := Resolve(ctx, provider, defaults, "")
	base := urls.Portal
	if base == "" {
		base = urls.Issuer
	}
	if base == "" {
		return "", false
	}
	home, err := saferedirect.ValidateShape(strings.TrimRight(base, "/") + "/")
	return home, err == nil
}

// parseBase parses a base URL that may lack its scheme. bare reports that it
// lacked the "//" too ("localhost:3500").
func parseBase(raw string) (u *url.URL, bare bool, err error) {
	raw = strings.TrimSpace(raw)
	i := strings.IndexAny(raw, "/?#")
	hasAuthority := i >= 0 && strings.HasPrefix(raw[i:], "//") && (i == 0 || raw[i-1] == ':')
	if !hasAuthority {
		raw = "//" + raw
	}
	u, err = url.Parse(raw)
	return u, !hasAuthority, err
}

// IsLocalhost reports whether raw, with or without a scheme, points at
// localhost or a loopback address. It is the one definition behind the release
// guards and the swap, so what the swap acts on is what the guards refuse.
func IsLocalhost(raw string) bool {
	u, _, err := parseBase(raw)
	return err == nil && isLocalHostname(u.Hostname())
}

func isLocalHostname(host string) bool {
	return strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback()
}

// AllowedInRelease reports whether raw may be an external base URL of a release
// deployment: an absolute http(s) URL that is not localhost.
func AllowedInRelease(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") &&
		u.Hostname() != "" && !IsLocalhost(raw)
}

// SwapLocalhostHost rewrites base's host to the one in reqHost when base
// satisfies IsLocalhost. base's port is preserved. Parse errors, other
// configurations and a process without AllowLocalhostSwap return base
// unchanged.
//
// reqHost is the value of the inbound request's Host header (may include
// :port). The port portion is stripped before being applied.
func SwapLocalhostHost(base, reqHost string) string {
	if !swapAllowed.Load() {
		return base
	}
	u, bare, err := parseBase(base)
	if err != nil || !isLocalHostname(u.Hostname()) {
		return base
	}
	host := (&url.URL{Host: reqHost}).Hostname() // unlike a cut at ':', right for IPv6
	if host == "" || host == u.Hostname() {
		return base
	}
	if p := u.Port(); p != "" {
		u.Host = net.JoinHostPort(host, p)
	} else if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	} else {
		u.Host = host
	}
	if bare {
		return strings.TrimPrefix(u.String(), "//")
	}
	return u.String()
}
