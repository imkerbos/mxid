package bootstrap

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/joho/godotenv"
	"github.com/spf13/viper"

	"github.com/imkerbos/mxid/pkg/urlswap"
)

// Config holds all application configuration.
type Config struct {
	Server    ServerConfig    `mapstructure:"server"`
	Database  DatabaseConfig  `mapstructure:"database"`
	Redis     RedisConfig     `mapstructure:"redis"`
	Session   SessionConfig   `mapstructure:"session"`
	Security  SecurityConfig  `mapstructure:"security"`
	Tenant    TenantConfig    `mapstructure:"tenant"`
	Crypto    CryptoConfig    `mapstructure:"crypto"`
	GeoIP     GeoIPConfig     `mapstructure:"geoip"`
	Log       LogConfig       `mapstructure:"log"`
	Snowflake SnowflakeConfig `mapstructure:"snowflake"`
	Audit     AuditConfig     `mapstructure:"audit"`
}

type ServerConfig struct {
	Port int    `mapstructure:"port"`
	Mode string `mapstructure:"mode"`
	// AllowedOrigins is the canonical list of front-end origins permitted
	// to call the backend with credentials. Drives BOTH the CORS
	// Access-Control-Allow-Origin response AND the CSRF Origin/Referer
	// allow-list — keeping them in a single source of truth prevents the
	// classic drift where CORS gets opened up but CSRF doesn't follow.
	// Empty falls back to a localhost dev defaults (vite ports).
	AllowedOrigins []string `mapstructure:"allowed_origins"`
	// IssuerURL is the externally-reachable root of MXID's protocol surface
	// (OIDC discovery, JWKS, SAML metadata, CAS endpoints). Returned as `iss`
	// in OIDC tokens and as EntityID in SAML metadata, so it MUST match
	// whatever client SPs are configured to expect.
	//
	// Production (single-domain deploy): same value as PortalURL, since
	// nginx routes /protocol/* to the backend on the same host. Dev: backend
	// port, e.g. http://localhost:10050.
	IssuerURL string `mapstructure:"issuer_url"`
	// PortalURL is the externally-reachable base URL of the portal SPA.
	// Used by OIDC handler to redirect users to login / consent screens.
	// Production single-domain deploy: same origin as issuer (nginx routes
	// /login and /consent to the portal SPA build). Dev: split port
	// localhost:3501 served by Vite.
	PortalURL string `mapstructure:"portal_url"`
	// ConsoleURL is the externally-reachable base URL of the admin console
	// SPA. Returned to the client by /api/v1/system/info so the in-console
	// docs page can render copy-paste-ready endpoint URLs. Optional —
	// defaults to PortalURL if blank (single-domain deploy).
	ConsoleURL string `mapstructure:"console_url"`
	// TrustedProxies lists CIDRs/IPs whose X-Forwarded-For headers the
	// router should honor when resolving client IP. Empty = gin defaults
	// (trust everything → unsafe in prod). Dev compose puts the vite
	// containers on 172.x and host gateway on 192.168.x, so we list the
	// RFC1918 ranges by default. Production should narrow this to the
	// actual edge proxy IPs.
	TrustedProxies []string `mapstructure:"trusted_proxies"`
}

// IsRelease reports whether the server is running in production ("release")
// mode. This is the single source of truth for the Mode=="release" string
// comparison scattered across bootstrap; new code MUST gate on this helper
// rather than re-comparing the raw string.
func (s ServerConfig) IsRelease() bool {
	return s.Mode == "release"
}

// DevIssuerFallback is the boot-time issuer used in debug mode, where nginx
// fronts the API on :3500 (distinct from the backend's direct port).
const DevIssuerFallback = "http://localhost:3500"

// ResolveBootIssuer picks the boot-time external issuer (OIDC `iss` / SAML
// EntityID base / CAS root) passed to the protocol handlers. Precedence:
//
//  1. envOverride (MXID_ISSUER) — explicit, wins everywhere; the dev escape
//     hatch and back-compat for deploys that already set it.
//  2. server.issuer_url — but only in release mode, where it is validated
//     non-empty and non-localhost. In debug it is intentionally ignored so the
//     nginx-fronted :3500 default holds regardless of the config template.
//  3. DevIssuerFallback (localhost:3500).
//
// The admin ExternalURLs setting still overrides the result per request via
// urlswap; this only governs the boot-time default.
func (s ServerConfig) ResolveBootIssuer(envOverride string) string {
	issuer := DevIssuerFallback
	if s.IsRelease() && s.IssuerURL != "" {
		issuer = s.IssuerURL
	}
	if envOverride != "" {
		issuer = envOverride
	}
	return issuer
}

type DatabaseConfig struct {
	Host         string `mapstructure:"host"`
	Port         int    `mapstructure:"port"`
	Name         string `mapstructure:"name"`
	User         string `mapstructure:"user"`
	Password     string `mapstructure:"password"`
	MaxOpenConns int    `mapstructure:"max_open_conns"`
	MaxIdleConns int    `mapstructure:"max_idle_conns"`
	LogLevel     string `mapstructure:"log_level"`
}

func (d *DatabaseConfig) DSN() string {
	return fmt.Sprintf(
		"host=%s port=%d user=%s password=%s dbname=%s sslmode=disable TimeZone=Asia/Shanghai",
		d.Host, d.Port, d.User, d.Password, d.Name,
	)
}

// MaskedDSN returns the DSN with the password replaced by ***. Use this
// in any log line that needs to identify which database we connected to;
// the real DSN with password in clear must never reach the log stream.
func (d *DatabaseConfig) MaskedDSN() string {
	return fmt.Sprintf(
		"host=%s port=%d user=%s password=*** dbname=%s",
		d.Host, d.Port, d.User, d.Name,
	)
}

type RedisConfig struct {
	Host     string `mapstructure:"host"`
	Port     int    `mapstructure:"port"`
	DB       int    `mapstructure:"db"`
	Password string `mapstructure:"password"`
	PoolSize int    `mapstructure:"pool_size"`
}

func (r *RedisConfig) Addr() string {
	return fmt.Sprintf("%s:%d", r.Host, r.Port)
}

type SessionConfig struct {
	IdleTimeout     time.Duration `mapstructure:"idle_timeout"`
	AbsoluteTimeout time.Duration `mapstructure:"absolute_timeout"`
	CookieSecure    bool          `mapstructure:"cookie_secure"`
	CookieDomain    string        `mapstructure:"cookie_domain"`
	// CrossSiteCookies flips the PORTAL session cookie to SameSite=None so the
	// form-fill browser extension can send it on its cross-site fetch to the
	// reveal endpoint. Opt-in (default Lax) — it widens CSRF surface, so enable
	// it ONLY for deployments running the extension, and requires cookie_secure
	// (SameSite=None mandates Secure, hence HTTPS). The console cookie stays Lax.
	CrossSiteCookies bool `mapstructure:"cross_site_cookies"`
}

type SecurityConfig struct {
	Password PasswordConfig `mapstructure:"password"`
	Login    LoginConfig    `mapstructure:"login"`
}

type PasswordConfig struct {
	MinLength        int  `mapstructure:"min_length"`
	RequireUppercase bool `mapstructure:"require_uppercase"`
	RequireLowercase bool `mapstructure:"require_lowercase"`
	RequireNumber    bool `mapstructure:"require_number"`
	RequireSpecial   bool `mapstructure:"require_special"`
	HistoryCount     int  `mapstructure:"history_count"`
	ExpireDays       int  `mapstructure:"expire_days"`
	ExpireWarnDays   int  `mapstructure:"expire_warn_days"`
}

type LoginConfig struct {
	MaxFailedAttempts    int           `mapstructure:"max_failed_attempts"`
	LockoutDuration      time.Duration `mapstructure:"lockout_duration"`
	CaptchaAfterFailures int           `mapstructure:"captcha_after_failures"`
}

type TenantConfig struct {
	DefaultID int64 `mapstructure:"default_id"`
}

// CryptoConfig groups symmetric-key material used for encrypting at-rest secrets
// (OIDC signing private keys, future Vault-backed secrets, etc).
//
// KeyEncryptionKey is a base64-encoded 32-byte (256-bit) AES master key.
// Source (priority order):
//
//  1. Env var MXID_CRYPTO_KEY_ENCRYPTION_KEY
//  2. YAML key crypto.key_encryption_key
//
// Missing or malformed key MUST cause server startup to fail fast.
//
// AuditChainKey is a base64-encoded HMAC key used by the audit Chainer to
// seal the tamper-evident hash chain (mxid_audit_entry.entry_hash). Same
// sourcing convention as KeyEncryptionKey:
//
//  1. Env var MXID_CRYPTO_AUDIT_CHAIN_KEY
//  2. YAML key crypto.audit_chain_key
//
// Missing key MUST cause server startup to fail fast in release mode; a
// malformed (non-base64) value MUST fail startup in all modes (see
// app.Run wiring) since silently running with a zero/garbage key would
// produce a chain nobody can verify.
//
// AuditAnchorKey is a base64-encoded ed25519 seed used to sign periodic
// anchors of the audit hash chain (a Merkle/rolling digest checkpoint
// written to the anchor sink — see AuditConfig). Same sourcing convention:
//
//  1. Env var MXID_CRYPTO_AUDIT_ANCHOR_KEY
//  2. YAML key crypto.audit_anchor_key
//
// Missing key MUST cause server startup to fail fast in release mode when
// audit.anchor_enabled is true (see validateSecrets), for the same reason
// as AuditChainKey: an unanchored or unverifiably-anchored chain defeats
// the tamper-evidence guarantee.
//
// AuditAnchorRetiredPubKeys is a comma-separated list of base64-encoded
// ed25519 public keys retired from anchoring. When a key is rotated, the old
// key is added here so that anchors signed with it can still be verified by
// the audit verifier. Source:
//
//  1. Env var MXID_CRYPTO_AUDIT_ANCHOR_RETIRED_PUBKEYS
//  2. YAML key crypto.audit_anchor_retired_pubkeys
//
// Optional; when empty, only the active AuditAnchorKey's public key can verify.
type CryptoConfig struct {
	KeyEncryptionKey          string `mapstructure:"key_encryption_key"`
	AuditChainKey             string `mapstructure:"audit_chain_key"`
	AuditAnchorKey            string `mapstructure:"audit_anchor_key"`
	AuditAnchorRetiredPubKeys string `mapstructure:"audit_anchor_retired_pubkeys"`
}

// GeoIPConfig points the audit subsystem at a MaxMind GeoLite2-City
// .mmdb file. When DatabasePath is empty the audit service uses the
// NoopResolver and geo columns stay null.
type GeoIPConfig struct {
	DatabasePath string `mapstructure:"database_path"`
}

type LogConfig struct {
	Level    string `mapstructure:"level"`
	Format   string `mapstructure:"format"`
	Output   string `mapstructure:"output"`
	FilePath string `mapstructure:"file_path"`
}

type SnowflakeConfig struct {
	NodeID int64 `mapstructure:"node_id"`
}

// AuditConfig controls audit anchoring: periodically sealing a range of the
// tamper-evident hash chain into a signed Merkle root.
//
// Anchors are always written to mxid_audit_anchor, where they act as
// checkpoints — a ~375-byte summary of a range, which is what lets a range be
// verified (and later archived) without walking the chain from genesis.
//
// Writing them additionally to an EXTERNAL sink is a separate, optional
// concern. It is what would catch an attacker holding database write access,
// since they cannot also rewrite a copy held outside the database. It is off by
// default because the guarantee is only real when the sink is genuinely outside
// the DB's trust domain — a file on the pod's own volume is not — and because
// a sink that is written by one replica and read by another is a source of
// operational failure rather than assurance.
type AuditConfig struct {
	// AnchorEnabled turns anchoring on. Defaults to true: the checkpoints are
	// cheap and are a prerequisite for range verification. When true in release
	// mode, Crypto.AuditAnchorKey MUST be set (validateSecrets fails closed).
	AnchorEnabled bool `mapstructure:"anchor_enabled"`
	// LedgerRetention enables pruning of mxid_audit_entry under the same
	// AuditPolicy.RetentionDays that governs mxid_audit_log.
	//
	// OFF by default, and deliberately a separate switch from the log's
	// retention, because the consequences are not comparable. Dropping a log
	// partition discards a view that can be rebuilt from the ledger; pruning
	// the ledger discards the evidence itself. What survives is the anchor and
	// a signed checkpoint — enough to prove the remaining chain is intact and
	// that the pruned range existed, but not what it contained.
	//
	// Turning it on is what makes RetentionDays an honest promise: with it off,
	// the ledger keeps every payload (including personal data) for ever, no
	// matter what retention is configured.
	LedgerRetention bool `mapstructure:"ledger_retention"`
	// AnchorSinkPath enables the optional external sink and names the file that
	// signed anchors are appended to. EMPTY (the default) means no external
	// sink: anchors are database checkpoints only.
	//
	// Only set this to a path that is outside the database's blast radius and
	// writable by every replica — otherwise it buys operational risk without
	// buying the guarantee. Anchors are written by whichever replica holds the
	// leader lock, so a per-pod volume scatters them and makes verification
	// fail on whichever pod it runs from.
	AnchorSinkPath string `mapstructure:"anchor_sink_path"`
	// MinRetentionDays is the floor an administrator may not set
	// AuditPolicy.RetentionDays below. Retention is runtime-editable in the
	// console, and nothing stopped an operator from quietly dialling it down to
	// a week — which is a way to destroy evidence that leaves no evidence.
	// Regimes that mandate a retention period (China's MLPS 2.0 and its
	// six-month rule, among others) are asserting exactly this floor.
	//
	// A pointer so that "not configured" and "configured as zero" are different
	// things: unset takes DefaultAuditRetentionFloorDays, an explicit 0 means
	// the deployment genuinely wants no floor. Read it through
	// RetentionFloorDays, never directly.
	MinRetentionDays *int `mapstructure:"min_retention_days"`
	// Forward mirrors every audit record to a collector outside the database as
	// it is written. The chain proves nobody rewrote history; it does nothing
	// about someone with database access dropping the table, and an off-host
	// copy is what survives that. It is also what "centralised log management"
	// controls ask for.
	//
	// Deliberately boot-time configuration rather than a console setting: where
	// the audit stream points is itself a security control, and an
	// administrator who can silently redirect it into a black hole has undone
	// the reason for having it.
	Forward AuditForwardConfig `mapstructure:"forward"`
}

// AuditForwardConfig points the audit mirror at a syslog collector.
type AuditForwardConfig struct {
	// Addr is host:port. EMPTY (the default) disables forwarding.
	Addr string `mapstructure:"addr"`
	// Proto is udp, tcp or tcp+tls. Defaults to tcp: UDP cannot tell you the
	// records stopped arriving, and silence is the one failure mode an audit
	// mirror must not have.
	Proto string `mapstructure:"proto"`
	// Facility is the syslog facility number. Defaults to 13 (log audit), which
	// is the one reserved for this and what collectors route on.
	Facility *int `mapstructure:"facility"`
	// QueueSize bounds how far forwarding may fall behind before it drops.
	// Zero uses the package default.
	QueueSize int `mapstructure:"queue_size"`
	// TLSInsecureSkipVerify disables collector certificate verification for
	// tcp+tls. Only for a collector using a self-signed certificate on a
	// trusted network — it turns the transport into obfuscation.
	TLSInsecureSkipVerify bool `mapstructure:"tls_insecure_skip_verify"`
	// TLSServerName overrides the name checked in the collector's certificate,
	// for the common case of dialling by IP.
	TLSServerName string `mapstructure:"tls_server_name"`
}

// DefaultAuditFacility is the syslog facility audit records carry: 13, "log
// audit", the one the RFC reserves for exactly this stream.
const DefaultAuditFacility = 13

// ResolvedProto is the transport, defaulting to TCP.
func (c AuditForwardConfig) ResolvedProto() string {
	if c.Proto == "" {
		return "tcp"
	}
	return c.Proto
}

// ResolvedFacility is the syslog facility, defaulting to DefaultAuditFacility.
func (c AuditForwardConfig) ResolvedFacility() int {
	if c.Facility == nil {
		return DefaultAuditFacility
	}
	return *c.Facility
}

// DefaultAuditRetentionFloorDays is the retention floor applied when the
// deployment does not name one. Six months: the shortest period the common
// audit-retention mandates settle on, and comfortably under the product's own
// 365-day default, so it constrains nobody who has not gone looking for a
// shorter one.
const DefaultAuditRetentionFloorDays = 180

// RetentionFloorDays is the configured floor, resolving the unset case. Zero
// means no floor.
func (c AuditConfig) RetentionFloorDays() int {
	if c.MinRetentionDays == nil {
		return DefaultAuditRetentionFloorDays
	}
	if *c.MinRetentionDays < 0 {
		return 0
	}
	return *c.MinRetentionDays
}

// LoadConfig reads configuration from file and environment variables.
func LoadConfig(configPath string) (*Config, error) {
	// Load .env into the process environment before Viper reads env overrides.
	// Best-effort: a missing .env is fine (prod injects MXID_* directly via the
	// orchestrator / secret manager). This is what lets `make dev` (air, host
	// process — no docker) pick up secrets that are intentionally absent from
	// the committed config.yaml. Existing env vars are NOT overwritten.
	_ = godotenv.Load()

	v := viper.New()

	v.SetConfigName("config")
	v.SetConfigType("yaml")
	v.AddConfigPath(configPath)
	v.AddConfigPath("configs")
	v.AddConfigPath(".")

	if err := v.ReadInConfig(); err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}

	// Load environment-specific overlay on top of the base config.yaml.
	// Selected by MXID_CONFIG_ENV (e.g. "prod" -> config.prod.yaml, "dev" ->
	// config.dev.yaml), NOT by server.mode — the gin mode (debug/release) is a
	// separate concern. A missing overlay file is fine (base config stands alone).
	if env := os.Getenv("MXID_CONFIG_ENV"); env != "" {
		v.SetConfigName("config." + env)
		_ = v.MergeInConfig()
	}

	// Environment variable overrides: MXID_DATABASE_HOST, MXID_REDIS_PORT, etc.
	v.SetEnvPrefix("MXID")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()

	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("unmarshal config: %w", err)
	}

	// List-valued keys can't ride viper's AutomaticEnv (a single env var is a
	// scalar). Handle the one that matters for deployment explicitly:
	// MXID_SERVER_ALLOWED_ORIGINS="https://a,https://b" → []string. This is the
	// CORS/CSRF allow-list — the one origin setting that MUST be known at boot
	// (it gates who may even reach the console to change other settings).
	if raw := os.Getenv("MXID_SERVER_ALLOWED_ORIGINS"); raw != "" {
		cfg.Server.AllowedOrigins = splitAndTrim(raw)
	}

	// MXID_SERVER_TRUSTED_PROXIES="10.0.0.0/8,192.168.1.0/24" → []string. Same
	// list-can't-ride-AutomaticEnv reason. Behind a reverse proxy / internal LB
	// this MUST be narrowed to the edge proxy CIDR(s) so c.ClientIP() resolves the
	// real client from X-Forwarded-For instead of collapsing every intranet client
	// onto the LB IP (which would break per-client audit / rate-limit / conditional
	// access). Unset → the broad RFC1918 default (with a release-mode warning).
	if raw := os.Getenv("MXID_SERVER_TRUSTED_PROXIES"); raw != "" {
		cfg.Server.TrustedProxies = splitAndTrim(raw)
	}

	if err := cfg.validateSecrets(); err != nil {
		return nil, fmt.Errorf("config secrets: %w", err)
	}

	return &cfg, nil
}

// splitAndTrim splits a comma-separated env value into a clean slice, dropping
// empty entries and surrounding whitespace.
func splitAndTrim(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// devDefaultDBPasswords lists passwords known to ship with the example
// configs / docker-compose. Booting prod with one of these is almost
// certainly a misconfiguration — fail fast rather than expose a public
// install with the literal "12345" example credential.
var devDefaultDBPasswords = map[string]struct{}{
	"":         {},
	"12345":    {},
	"123456":   {},
	"password": {},
	"postgres": {},
	"admin":    {},
	"root":     {},
}

// leakedDevKEKs lists key-encryption-key values that were ever committed to the
// repo (and are therefore public via git history). A release deploy booting
// with one of these is a hard failure: anyone can decrypt every OIDC signing
// key. New leaks must be appended here whenever a committed KEK is rotated out.
var leakedDevKEKs = map[string]struct{}{
	"XH76Q0Vwe81cFhXaML+fWrvAffwQCp2bwUMRofcosfI=": {},
}

// validateSecrets blocks startup when a production-mode deployment is
// running with placeholder credentials. Release-mode checks:
//   - database.password is set and not one of the dev defaults
//   - redis.password is set and not one of the dev defaults (cache holds
//     sessions/tokens — an unauthenticated prod redis is a hard no)
//   - crypto.key_encryption_key is set AND is not a value that ever leaked
//     into git history (the MasterKey loader rejects malformed base64
//     separately)
//   - crypto.audit_chain_key is set
//   - crypto.audit_anchor_key is set, when audit.anchor_enabled is true
//     (the default)
//   - session.cookie_secure is true (cookies must be Secure over the
//     public internet)
//   - the effective issuer and, when set, server.portal_url are not localhost
//
// Debug mode allows the placeholders so `make dev` keeps working.
func (c *Config) validateSecrets() error {
	if c.Server.Mode != "release" {
		return nil
	}
	if _, bad := devDefaultDBPasswords[strings.TrimSpace(c.Database.Password)]; bad {
		return fmt.Errorf("database.password looks like a dev placeholder; set MXID_DATABASE_PASSWORD")
	}
	if _, bad := devDefaultDBPasswords[strings.TrimSpace(c.Redis.Password)]; bad {
		return fmt.Errorf("redis.password is empty or a dev placeholder; set MXID_REDIS_PASSWORD")
	}
	kek := strings.TrimSpace(c.Crypto.KeyEncryptionKey)
	if kek == "" {
		return fmt.Errorf("crypto.key_encryption_key not set; export MXID_CRYPTO_KEY_ENCRYPTION_KEY=$(openssl rand -base64 32)")
	}
	if _, leaked := leakedDevKEKs[kek]; leaked {
		return fmt.Errorf("crypto.key_encryption_key is a value that leaked into git history; rotate it: export MXID_CRYPTO_KEY_ENCRYPTION_KEY=$(openssl rand -base64 32)")
	}
	if strings.TrimSpace(c.Crypto.AuditChainKey) == "" {
		return fmt.Errorf("crypto.audit_chain_key not set; export MXID_CRYPTO_AUDIT_CHAIN_KEY=$(openssl rand -base64 32)")
	}
	if c.Audit.AnchorEnabled {
		anchorKey := strings.TrimSpace(c.Crypto.AuditAnchorKey)
		if anchorKey == "" {
			return fmt.Errorf("crypto.audit_anchor_key not set but audit anchoring is enabled; export MXID_CRYPTO_AUDIT_ANCHOR_KEY=$(openssl rand -base64 32) or set MXID_AUDIT_ANCHOR_ENABLED=false")
		}
	}
	if !c.Session.CookieSecure {
		return fmt.Errorf("session.cookie_secure must be true in release mode (HTTPS required)")
	}
	// Fail fast on a misconfigured deployment host rather than silently degrading:
	// an empty allow-list collapses CORS/CSRF to localhost defaults, and a
	// localhost/empty issuer mints tokens with an unreachable iss.
	if len(c.Server.AllowedOrigins) == 0 {
		return fmt.Errorf("server.allowed_origins must be set in release mode; export MXID_SERVER_ALLOWED_ORIGINS")
	}
	// Validate the issuer that will actually be used, not the config field.
	// MXID_ISSUER outranks server.issuer_url in ResolveBootIssuer, so checking
	// the field alone left the override unguarded: the dev compose file carries
	// MXID_ISSUER=${MXID_ISSUER:-http://localhost:3500}, and a deployment
	// derived from it keeps a localhost issuer in release however carefully
	// MXID_SERVER_ISSUER_URL was set. That is not merely a wrong issuer — a
	// localhost base is what makes urlswap.SwapLocalhostHost substitute the
	// request's Host header, handing SAML EntityID and CAS service URLs to
	// whoever sets that header.
	iss := strings.TrimSpace(c.Server.ResolveBootIssuer(os.Getenv("MXID_ISSUER")))
	if iss == "" || strings.Contains(iss, "localhost") || strings.Contains(iss, "127.0.0.1") {
		return fmt.Errorf("the effective issuer must be an externally-reachable URL in release mode (not empty/localhost); set MXID_SERVER_ISSUER_URL, and unset MXID_ISSUER if it is carrying a localhost value from a dev compose file")
	}
	// Same Host-header substitution for the portal: every login redirect is
	// built on it. Empty is fine — it falls back to the issuer checked above.
	if urlswap.IsLocalhost(c.Server.PortalURL) {
		return fmt.Errorf("server.portal_url must be an externally-reachable URL in release mode (not localhost); set MXID_SERVER_PORTAL_URL")
	}
	return nil
}
