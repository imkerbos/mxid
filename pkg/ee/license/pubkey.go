package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
)

// vendorPublicKeyB64 is the embedded Ed25519 public key that verifies license
// signatures. It is intentionally HARDCODED (not env-configurable): allowing an
// operator to swap it would let them forge any license. The matching private
// key is held offline by the vendor (see cmd/license-sign).
//
// This is the vendor signing key with key id 2026-12. It replaced the original
// key in v1.18.3; licenses signed by the previous key no longer verify.
const vendorPublicKeyB64 = "qHepGKzkHYJJ8qxSigg8xqfpvKsRRlSIVCnUD6kVCO4="

func publicKey() (ed25519.PublicKey, error) {
	if vendorPublicKeyB64 == "" {
		return nil, errors.New("license: no vendor public key embedded")
	}
	raw, err := base64.StdEncoding.DecodeString(vendorPublicKeyB64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("license: bad embedded public key")
	}
	return ed25519.PublicKey(raw), nil
}
