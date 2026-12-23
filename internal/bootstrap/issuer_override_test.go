package bootstrap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/imkerbos/mxid/pkg/urlswap"
)

// MXID_ISSUER outranks server.issuer_url in ResolveBootIssuer, so validating
// the config field alone left the override unguarded.
//
// This is not a hypothetical env var: deploy/compose/docker-compose.dev.yml
// carries MXID_ISSUER=${MXID_ISSUER:-http://localhost:3500}, so a deployment
// derived from that file keeps a localhost issuer in release however carefully
// MXID_SERVER_ISSUER_URL was set.
//
// The issuer is the SAML EntityID, the OIDC iss and the base of CAS URLs.

func releaseConfigWithGoodIssuer() *Config {
	return &Config{
		Server: ServerConfig{
			Mode:           "release",
			AllowedOrigins: []string{"https://id.example.com"},
			IssuerURL:      "https://id.example.com",
		},
		Database: DatabaseConfig{Password: "fake-pw-1"},
		Redis:    RedisConfig{Password: "fake-pw-2"},
		Crypto: CryptoConfig{
			KeyEncryptionKey: "non-empty",
			AuditChainKey:    "non-empty",
			AuditAnchorKey:   "non-empty",
		},
		Session: SessionConfig{CookieSecure: true},
	}
}

func TestValidateSecrets_ReleaseRejectsLocalhostIssuerFromTheEnvOverride(t *testing.T) {
	for name, override := range map[string]string{
		"dev compose default": "http://localhost:3500",
		"loopback address":    "http://127.0.0.1:3500",
		"IPv6 loopback":       "http://[::1]:3500",
		"other loopback":      "http://127.0.0.2:3500",
		"upper case":          "http://LOCALHOST:3500",
		"no scheme":           "localhost:3500",
		"scheme-relative":     "//localhost:3500",
		"public, no scheme":   "sso.example.com",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("MXID_ISSUER", override)

			cfg := releaseConfigWithGoodIssuer()
			err := cfg.validateSecrets()
			if err == nil {
				t.Fatalf("release mode started with an effective issuer of %q; server.issuer_url was "+
					"set correctly but MXID_ISSUER outranks it, so the running issuer is localhost and "+
					"the request Host header decides SAML EntityID and CAS service URLs", override)
			}
			if !strings.Contains(err.Error(), "MXID_ISSUER") {
				t.Fatalf("the error must name the variable actually at fault, got: %v", err)
			}
		})
	}
}

func TestValidateSecrets_ReleaseAcceptsARealEnvOverride(t *testing.T) {
	// The override exists for legitimate reasons; only a localhost value is
	// rejected.
	for _, issuer := range []string{
		"https://sso.example.com",
		"https://localhost.example.com", // localhost only in the name
		"https://sso.example.com/127.0.0.1",
	} {
		t.Setenv("MXID_ISSUER", issuer)
		cfg := releaseConfigWithGoodIssuer()
		if err := cfg.validateSecrets(); err != nil {
			t.Fatalf("MXID_ISSUER %q must be accepted, got %v", issuer, err)
		}
	}
}

func TestValidateSecrets_ReleaseStillRejectsALocalhostConfigField(t *testing.T) {
	// The original check must keep working when no override is present.
	t.Setenv("MXID_ISSUER", "")

	cfg := releaseConfigWithGoodIssuer()
	cfg.Server.IssuerURL = "http://localhost:3500"
	if err := cfg.validateSecrets(); err == nil {
		t.Fatal("a localhost server.issuer_url must still fail in release")
	}
}

// Loading the config is what decides whether base URLs may follow the Host
// header: in development only.
func TestLoadConfigSwitchesTheLocalhostSwap(t *testing.T) {
	t.Cleanup(func() { urlswap.AllowLocalhostSwap(false) })
	const base = "http://localhost:3500"
	for mode, want := range map[string]string{
		"debug":   "http://id.example.com:3500",
		"release": base,
	} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir) // LoadConfig also looks at the working directory
			t.Setenv("MXID_ISSUER", "")
			t.Setenv("MXID_CONFIG_ENV", "")
			t.Setenv("MXID_SERVER_MODE", mode)
			yaml := `
server: {mode: ` + mode + `, issuer_url: "https://id.example.com", allowed_origins: ["https://id.example.com"]}
database: {password: fake-pw-1}
redis: {password: fake-pw-2}
session: {cookie_secure: true}
crypto: {key_encryption_key: non-empty, audit_chain_key: non-empty, audit_anchor_key: non-empty}
`
			if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			// Start from the opposite state, so that not setting it shows.
			urlswap.AllowLocalhostSwap(mode == "release")
			if _, err := LoadConfig(dir); err != nil {
				t.Fatal(err)
			}
			if got := urlswap.SwapLocalhostHost(base, "id.example.com"); got != want {
				t.Fatalf("%s: %q, want %q", mode, got, want)
			}
		})
	}
}
