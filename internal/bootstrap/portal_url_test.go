package bootstrap

import (
	"strings"
	"testing"
)

// Every login redirect is built on the portal URL; a localhost one is a
// development value that reaches no user.

func TestValidateSecrets_ReleaseRejectsALocalhostPortal(t *testing.T) {
	t.Setenv("MXID_ISSUER", "")
	for name, portal := range map[string]string{
		"shipped dev default": "http://localhost:3501",
		"no port":             "https://localhost",
		"upper case":          "http://LOCALHOST:3501",
		"loopback address":    "http://127.0.0.1:3501",
		"IPv6 loopback":       "http://[::1]:3501",
		"IPv6, no port":       "http://[::1]/",
		"no scheme":           "localhost:3501",
		"surrounding space":   " http://localhost:3501 ",
		"scheme-relative":     "//localhost:3501",
		"IPv4-mapped IPv6":    "http://[::ffff:127.0.0.1]:3501",
		"other loopback":      "http://127.0.0.2:3501",
		// Not localhost, but not a URL a browser can be sent to either.
		"public, no scheme": "id.example.com",
		"relative":          "/portal",
		"blank":             "  ",
	} {
		t.Run(name, func(t *testing.T) {
			cfg := releaseConfigWithGoodIssuer()
			cfg.Server.PortalURL = portal
			err := cfg.validateSecrets()
			if err == nil {
				t.Fatalf("release mode started with a portal URL of %q", portal)
			}
			if !strings.Contains(err.Error(), "MXID_SERVER_PORTAL_URL") {
				t.Fatalf("the error must name the variable to set, got: %v", err)
			}
		})
	}
}

func TestValidateSecrets_ReleaseAcceptsAnEmptyOrPublicPortal(t *testing.T) {
	t.Setenv("MXID_ISSUER", "")
	for name, portal := range map[string]string{
		// Empty falls back to the issuer, which is validated on its own.
		"empty":                       "",
		"public":                      "https://id.example.com",
		"localhost only in the name":  "https://localhost.example.com",
		"localhost only in the path":  "https://id.example.com/localhost",
		"documentation range address": "https://192.0.2.10:8443",
	} {
		t.Run(name, func(t *testing.T) {
			cfg := releaseConfigWithGoodIssuer()
			cfg.Server.PortalURL = portal
			if err := cfg.validateSecrets(); err != nil {
				t.Fatalf("portal URL %q must be accepted, got %v", portal, err)
			}
		})
	}
}

func TestValidateSecrets_DebugAllowsALocalhostPortal(t *testing.T) {
	cfg := &Config{Server: ServerConfig{Mode: "debug", PortalURL: "http://localhost:3501"}}
	if err := cfg.validateSecrets(); err != nil {
		t.Fatalf("debug mode must keep accepting localhost, got %v", err)
	}
}
