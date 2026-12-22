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
// DEV KEY — this is a development key pair generated for local testing. Before
// any real release, generate the production vendor key in the private license
// repo and replace this constant with its public half.
const vendorPublicKeyB64 = "kDytldykOxFOttul68P706SGTkiiK23HKrnQ7EITBbo="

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
	case "": // tokens issued before key ids existed
		b64 = vendorPublicKeyB64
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
