package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
)

// vendorPublicKey202612B64 is the embedded Ed25519 public key, key id 2026-12,
// that verifies license signatures. It is intentionally HARDCODED (not
// env-configurable): allowing an operator to swap it would let them forge any
// license. The matching private key is held offline by the vendor.
//
// It is the only key. The original one was dropped, as v1.18.3 did on the
// release line; adding it back would revive licenses those versions refuse.
const vendorPublicKey202612B64 = "qHepGKzkHYJJ8qxSigg8xqfpvKsRRlSIVCnUD6kVCO4="

// embeddedKey resolves a token's key id to a key compiled into this binary.
// It is a switch over constants, not a map, for the same reason the key is not
// env-configurable: nothing at runtime can add a trusted key.
//
// To rotate or add a key: add a constant and a case here, and have the signer
// stamp that kid. Tokens signed by the older keys keep verifying until their
// case is removed. Use trialOnly for a key that hands out evaluation licenses,
// so its leak cannot mint commercial ones.
func embeddedKey(kid string) (pub ed25519.PublicKey, trialOnly bool, err error) {
	var b64 string
	switch kid {
	// A token with no kid gets the current key too: v1.18.3 to v1.18.7 embed the
	// same key and ignore kid, so such tokens work there and must keep working.
	case "", "2026-12":
		b64 = vendorPublicKey202612B64
	default:
		return nil, false, ErrUnknownKey
	}
	pub, err = decodeKey(b64)
	return pub, trialOnly, err
}

func decodeKey(b64 string) (ed25519.PublicKey, error) {
	if b64 == "" {
		return nil, errors.New("license: no vendor public key embedded")
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("license: bad embedded public key")
	}
	return ed25519.PublicKey(raw), nil
}
