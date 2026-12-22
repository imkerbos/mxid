// Package license verifies Ed25519-signed MXID enterprise licenses and answers
// edition / feature questions. The vendor holds the private signing key; the
// app embeds only the public key (pubkey.go), so an operator cannot forge or
// edit a license to unlock EE features — the old admin-editable
// setting.License.EnableEnterprise boolean is replaced by this.
//
// Token format (compact, JWT-like, no header):
//
//	base64url(payload_json) "." base64url(ed25519_signature)
//
// CE is the default: an empty, malformed, signature-invalid, or lapsed token
// yields a CE Manager with no features. "Lapsed" means past expiry AND past the
// grace period (see GraceDays); inside the grace period the license still
// answers as EE.
package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

// Edition is the resolved product edition.
type Edition string

const (
	EditionCE Edition = "ce"
	EditionEE Edition = "ee"
)

// Product is this product's identifier. A license is bound to a product: the
// shared license-authority signs with a per-product key AND stamps this field,
// so a license issued for another product fails here even if a key leaked. When
// this verify code is later extracted into a shared licensekit, Product becomes
// a parameter; for now it's fixed to mxid.
const Product = "mxid"

// Payload is the signed license body. Format is shared with the
// license-authority signer (which imports this package), so changes here are
// the single source of truth for the token shape.
type Payload struct {
	Product   string    `json:"product"` // must equal Product ("mxid")
	Customer  string    `json:"customer"`
	Features  []Feature `json:"features"`
	IssuedAt  int64     `json:"iat"`
	ExpiresAt int64     `json:"exp"` // unix seconds; 0 = perpetual
	MaxUsers  int       `json:"max_users,omitempty"`
	// InstallID, when set, binds the license to one installation fingerprint
	// (see Fingerprint). Empty = portable (runs on any install).
	InstallID string `json:"install_id,omitempty"`
	// KeyID names the embedded vendor key that signed this token (see
	// embeddedKey). Empty = the original single key, so every token issued
	// before key ids existed keeps verifying.
	KeyID string `json:"kid,omitempty"`
	// LicenseID is the issuer's serial for this token. Display and ledger only;
	// nothing gates on it.
	LicenseID string `json:"lid,omitempty"`
	// Kind is KindTrial for a free evaluation license, empty for a commercial
	// one. It grants the same features; it exists so a trial-only signing key
	// cannot mint a commercial license, and so the console can say which it is.
	Kind string `json:"kind,omitempty"`
	// GraceDays overrides DefaultGraceDays for this token. A pointer because 0
	// ("no grace") must be distinguishable from "not set".
	GraceDays *int `json:"grace_days,omitempty"`
}

// KindTrial marks a free evaluation license (Payload.Kind).
const KindTrial = "trial"

const (
	// DefaultGraceDays is how long a license keeps answering as EE after its
	// expiry. Without it an install would drop to CE gates the second a
	// renewal is late, with nobody warned.
	DefaultGraceDays = 30
	// maxGraceDays bounds a token's own grace_days, so a signing slip cannot
	// turn a one-year license into an open-ended one.
	maxGraceDays = 90
	// maxTokenLen bounds what is base64-decoded and JSON-parsed BEFORE the
	// signature is checked (the key id is read from the unverified payload).
	maxTokenLen = 16 << 10
)

// graceSeconds is the grace period for p, in seconds. Perpetual licenses have
// none (there is no expiry to be late for).
func graceSeconds(p *Payload) int64 {
	if p == nil || p.ExpiresAt == 0 {
		return 0
	}
	days := DefaultGraceDays
	if p.GraceDays != nil {
		days = min(max(*p.GraceDays, 0), maxGraceDays)
	}
	return int64(days) * 24 * 60 * 60
}

var (
	ErrEmpty     = errors.New("license: empty token")
	ErrMalformed = errors.New("license: malformed token")
	ErrSignature = errors.New("license: bad signature")
	ErrExpired   = errors.New("license: expired")
	ErrProduct   = errors.New("license: wrong product")
	ErrInstall   = errors.New("license: bound to a different installation")
	// ErrUnknownKey — the token names a signing key this binary does not embed.
	ErrUnknownKey = errors.New("license: unknown signing key")
	// ErrKeyScope — the signing key is not allowed to issue this kind of
	// license (a trial-only key signed a commercial one).
	ErrKeyScope = errors.New("license: signing key may not issue this kind of license")
)

// Manager answers edition/feature questions for the loaded license. The zero
// value (and a CE Manager) safely report CE with no features.
type Manager struct {
	payload  *Payload
	features map[Feature]bool
	valid    bool
	// loadErr records why a non-empty token failed (for ops display); nil for
	// a clean CE (no token) or a valid EE license.
	loadErr error
	// now is the clock the Manager checks expiry against on every question.
	// nil = time.Now. A Manager is loaded once and then lives for as long as
	// the process does, so "valid at load" is not "valid now": reading the
	// clock per call is what makes expiry take effect without a restart, on
	// every replica at the same instant.
	now func() time.Time
}

func (m *Manager) clock() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

// live reports whether the license verified AND is not yet past expiry plus
// grace. Every edition/feature answer goes through here.
func (m *Manager) live() bool {
	if m == nil || !m.valid {
		return false
	}
	end := m.GraceEndsAt()
	return end.IsZero() || !m.clock().After(end)
}

// CE returns a community-edition Manager (no features).
func CE() *Manager { return &Manager{} }

// Load verifies a token against the embedded public key at time `now` and
// returns a Manager. A nil/empty token returns a CE Manager with no error.
// Any verification failure also returns a CE Manager, with LoadErr set so the
// caller can surface "license invalid → running as CE".
func Load(token string, now time.Time) *Manager {
	token = strings.TrimSpace(token)
	// Checked before the key is fetched: "no license" is CE with no error, and
	// must stay that way even if the embedded key were unreadable.
	if token == "" {
		return &Manager{}
	}
	return loadResolved(embeddedKey, token, now, nil)
}

// loadResolved is Load against an explicit key resolver and clock. `now` only
// decides whether the token is accepted at load; from then on the Manager
// reads `clock` (nil = time.Now) so it lapses on its own. Tests pass their own
// resolver and a fixed clock; Load is the only non-test caller and always
// passes the embedded keys and the real clock, so this adds no runtime seam.
func loadResolved(resolve keyResolver, token string, now time.Time, clock func() time.Time) *Manager {
	token = strings.TrimSpace(token)
	if token == "" {
		return &Manager{}
	}
	p, err := verifyResolved(resolve, token, now)
	if err != nil {
		return &Manager{loadErr: err}
	}
	m := managerFor(p)
	m.now = clock
	return m
}

// keyResolver maps a key id to a trusted public key. trialOnly keys may sign
// only KindTrial licenses.
type keyResolver func(kid string) (pub ed25519.PublicKey, trialOnly bool, err error)

// verifyResolved verifies a token against whichever trusted key it names.
//
// The key id is read from the payload before the signature is checked. That is
// safe because it can only SELECT among keys compiled into this binary: a
// forged kid picks a key the forger still cannot sign for, and an unknown kid
// is refused. It never supplies key material.
func verifyResolved(resolve keyResolver, token string, now time.Time) (*Payload, error) {
	kid, err := peekKeyID(token)
	if err != nil {
		return nil, err
	}
	pub, trialOnly, err := resolve(kid)
	if err != nil {
		return nil, err
	}
	p, err := verifyWith(pub, token, now)
	if err != nil {
		return nil, err
	}
	if trialOnly && p.Kind != KindTrial {
		return nil, ErrKeyScope
	}
	return p, nil
}

// peekKeyID reads kid from the still-unverified payload. Bounded by
// maxTokenLen so an oversized paste is refused before any decoding.
func peekKeyID(token string) (string, error) {
	if len(token) > maxTokenLen {
		return "", ErrMalformed
	}
	seg, _, ok := strings.Cut(token, ".")
	if !ok {
		return "", ErrMalformed
	}
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return "", ErrMalformed
	}
	var head struct {
		KeyID string `json:"kid"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return "", ErrMalformed
	}
	return head.KeyID, nil
}

// managerFor builds the valid-EE Manager for a verified payload.
func managerFor(p *Payload) *Manager {
	feats := make(map[Feature]bool, len(p.Features))
	for _, f := range p.Features {
		feats[f] = true
	}
	return &Manager{payload: p, features: feats, valid: true}
}

// verifyWith checks a token against an explicit key.
//
// The embedded key is deliberately a compile-time constant so no operator can
// swap it, which also means the matching private half lives only in the vendor's
// license-authority repo — nothing in this repo can mint a token that gets past
// the signature check. Taking the key as a parameter (rather than reading a
// mutable package var) lets the tests sign with their own pair and exercise
// everything downstream of the signature: product binding, expiry, install
// binding. It adds no runtime seam, because Load is the only non-test caller and
// it always passes the embedded key.
func verifyWith(pub ed25519.PublicKey, token string, now time.Time) (*Payload, error) {
	if len(token) > maxTokenLen {
		return nil, ErrMalformed
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return nil, ErrMalformed
	}
	payloadRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrMalformed
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrMalformed
	}
	// Signature is over the exact base64url payload segment (parts[0]) so we
	// never depend on canonical JSON re-encoding.
	if !ed25519.Verify(pub, []byte(parts[0]), sig) {
		return nil, ErrSignature
	}
	var p Payload
	if err := json.Unmarshal(payloadRaw, &p); err != nil {
		return nil, ErrMalformed
	}
	if p.Product != Product {
		return nil, ErrProduct
	}
	// Install binding: a bound license only verifies on its installation.
	if p.InstallID != "" && p.InstallID != InstallFingerprint() {
		return nil, ErrInstall
	}
	// A token is refused only once it is past expiry AND grace. Inside the
	// grace period it loads as EE and the Manager reports InGrace.
	if p.ExpiresAt != 0 && now.Unix() > p.ExpiresAt+graceSeconds(&p) {
		return nil, ErrExpired
	}
	return &p, nil
}

// Sign produces a signed license token for the given payload. Used by the
// license-authority signer (it imports this package so the format never drifts
// from verification). Stamps Product automatically.
func Sign(priv ed25519.PrivateKey, p Payload) (string, error) {
	p.Product = Product
	body, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	seg := base64.RawURLEncoding.EncodeToString(body)
	sig := ed25519.Sign(priv, []byte(seg))
	return seg + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Edition reports CE or EE.
func (m *Manager) Edition() Edition {
	if m.live() {
		return EditionEE
	}
	return EditionCE
}

// IsEE reports whether a valid enterprise license is loaded.
func (m *Manager) IsEE() bool { return m.live() }

// State reports the precise license state for UI:
//   - "ee"      valid enterprise license (including the grace period — ask
//     InGrace to tell the two apart)
//   - "expired" a token is present but past its expiry and grace (running as CE)
//   - "invalid" a token is present but malformed / bad signature / wrong product
//   - "ce"      no token (Community Edition)
func (m *Manager) State() string {
	switch {
	case m == nil:
		return "ce"
	case m.live():
		return "ee"
	case m.valid: // verified at load, lapsed since
		return "expired"
	case m.loadErr == ErrExpired:
		return "expired"
	case m.loadErr == ErrInstall:
		return "mismatch"
	case m.loadErr != nil:
		return "invalid"
	default:
		return "ce"
	}
}

// Has reports whether the given EE feature is unlocked. CE → always false.
//
// Model: a valid EE license grants EVERY implemented feature — the product is
// "EE = all". The signed features[] list is kept on the payload for the record
// but no longer gates, so a newly shipped feature lights up on a binary upgrade
// with no re-issued license. Expiry flips m.valid off → CE → all false.
func (m *Manager) Has(f Feature) bool {
	if !m.live() {
		return false
	}
	return IsImplemented(f)
}

// EnabledFeatures returns the unlocked feature keys (nil for CE). Used by the
// bootstrap endpoint so the frontend can gate EE UI. Mirrors Has(): a valid EE
// license enables all implemented features, not just the signed subset.
func (m *Manager) EnabledFeatures() []Feature {
	if !m.live() {
		return nil
	}
	return slices.Clone(ImplementedFeatures)
}

// Customer returns the licensed customer name (empty for CE).
func (m *Manager) Customer() string {
	if m == nil || m.payload == nil {
		return ""
	}
	return m.payload.Customer
}

// ExpiresAt returns the license expiry (zero time for CE / perpetual).
func (m *Manager) ExpiresAt() time.Time {
	if m == nil || m.payload == nil || m.payload.ExpiresAt == 0 {
		return time.Time{}
	}
	return time.Unix(m.payload.ExpiresAt, 0)
}

// GraceEndsAt returns the instant the license stops answering as EE: expiry
// plus grace. Zero for CE / perpetual.
func (m *Manager) GraceEndsAt() time.Time {
	if m == nil || m.payload == nil || m.payload.ExpiresAt == 0 {
		return time.Time{}
	}
	return time.Unix(m.payload.ExpiresAt+graceSeconds(m.payload), 0)
}

// InGrace reports whether the license is past its expiry but still inside the
// grace period — EE still works, and the console should be nagging.
func (m *Manager) InGrace() bool {
	if !m.live() || m.payload == nil || m.payload.ExpiresAt == 0 {
		return false
	}
	return m.clock().Unix() > m.payload.ExpiresAt
}

// DaysLeft returns whole days until the license stops answering as EE (expiry
// before it, grace end during the grace period), rounded up so the last
// partial day still reads 1. ok is false for CE / perpetual / lapsed, where
// there is no countdown to show.
func (m *Manager) DaysLeft() (days int, ok bool) {
	if !m.live() || m.payload == nil || m.payload.ExpiresAt == 0 {
		return 0, false
	}
	until := m.ExpiresAt()
	if m.InGrace() {
		until = m.GraceEndsAt()
	}
	left := until.Sub(m.clock())
	if left <= 0 {
		return 0, true
	}
	const day = 24 * time.Hour
	return int((left + day - 1) / day), true
}

// Kind returns the license kind (KindTrial or "" for commercial / CE).
func (m *Manager) Kind() string {
	if m == nil || m.payload == nil {
		return ""
	}
	return m.payload.Kind
}

// LicenseID returns the issuer's serial (empty when the token carries none).
func (m *Manager) LicenseID() string {
	if m == nil || m.payload == nil {
		return ""
	}
	return m.payload.LicenseID
}

// MaxUsers exposes the signed user limit (0 = unlimited / unset).
func (m *Manager) MaxUsers() int {
	if m == nil || m.payload == nil {
		return 0
	}
	return m.payload.MaxUsers
}

// LoadErr returns why a supplied token failed verification (nil if CE-by-
// default or a valid license).
func (m *Manager) LoadErr() error {
	if m == nil {
		return nil
	}
	if m.valid && !m.live() {
		return ErrExpired // verified at load, lapsed since
	}
	return m.loadErr
}
