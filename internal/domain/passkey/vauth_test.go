package passkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// vAuthenticator is a test-only software authenticator: one ES256 credential,
// "none" attestation, a settable signature counter. It produces exactly the
// JSON a browser posts back from navigator.credentials.create / get.
type vAuthenticator struct {
	t      *testing.T
	key    *ecdsa.PrivateKey
	credID []byte
	// handle is the user.id from the creation options, echoed as userHandle.
	handle []byte
	// rpID and origin are what the authenticator / browser believe; tests
	// change them to simulate a phishing origin or a foreign RP.
	rpID   string
	origin string
	count  uint32
}

func newVAuthenticator(t *testing.T, rpID, origin string) *vAuthenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		t.Fatal(err)
	}
	return &vAuthenticator{t: t, key: key, credID: id, rpID: rpID, origin: origin}
}

type creationOpts struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		ExcludeCredentials []struct {
			ID string `json:"id"`
		} `json:"excludeCredentials"`
		AuthenticatorSelection struct {
			ResidentKey      string `json:"residentKey"`
			UserVerification string `json:"userVerification"`
		} `json:"authenticatorSelection"`
		Attestation string `json:"attestation"`
	} `json:"publicKey"`
}

type requestOpts struct {
	PublicKey struct {
		Challenge        string `json:"challenge"`
		RPID             string `json:"rpId"`
		AllowCredentials []struct {
			ID string `json:"id"`
		} `json:"allowCredentials"`
	} `json:"publicKey"`
}

func decodeOpts[T any](t *testing.T, opts any) T {
	t.Helper()
	raw, err := json.Marshal(opts)
	if err != nil {
		t.Fatal(err)
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("options JSON: %v (%s)", err, raw)
	}
	return out
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("base64url %q: %v", s, err)
	}
	return b
}

func (a *vAuthenticator) clientData(typ, challenge string) []byte {
	raw, err := json.Marshal(map[string]any{
		"type": typ, "challenge": challenge, "origin": a.origin, "crossOrigin": false,
	})
	if err != nil {
		a.t.Fatal(err)
	}
	return raw
}

func (a *vAuthenticator) authData(flags protocol.AuthenticatorFlags, attested []byte) []byte {
	h := sha256.Sum256([]byte(a.rpID))
	d := append([]byte{}, h[:]...)
	d = append(d, byte(flags))
	d = binary.BigEndian.AppendUint32(d, a.count)
	return append(d, attested...)
}

func (a *vAuthenticator) coseKey() []byte {
	pub := a.key.PublicKey
	raw, err := webauthncbor.Marshal(map[int64]any{
		1:  int64(webauthncose.EllipticKey),
		3:  int64(webauthncose.AlgES256),
		-1: int64(webauthncose.P256),
		-2: pub.X.FillBytes(make([]byte, 32)),
		-3: pub.Y.FillBytes(make([]byte, 32)),
	})
	if err != nil {
		a.t.Fatal(err)
	}
	return raw
}

// create answers creation options with a "none" attestation.
func (a *vAuthenticator) create(opts any) []byte {
	o := decodeOpts[creationOpts](a.t, opts)
	a.handle = unb64(a.t, o.PublicKey.User.ID)
	attested := make([]byte, 16) // zero AAGUID
	attested = binary.BigEndian.AppendUint16(attested, uint16(len(a.credID)))
	attested = append(attested, a.credID...)
	attested = append(attested, a.coseKey()...)
	ad := a.authData(protocol.FlagUserPresent|protocol.FlagUserVerified|protocol.FlagAttestedCredentialData, attested)
	attObj, err := webauthncbor.Marshal(map[string]any{
		"fmt": "none", "attStmt": map[string]any{}, "authData": ad,
	})
	if err != nil {
		a.t.Fatal(err)
	}
	cd := a.clientData("webauthn.create", o.PublicKey.Challenge)
	raw, err := json.Marshal(map[string]any{
		"id": b64(a.credID), "rawId": b64(a.credID), "type": "public-key",
		"response": map[string]any{
			"attestationObject": b64(attObj),
			"clientDataJSON":    b64(cd),
			"transports":        []string{"internal", "hybrid", "bogus"},
		},
	})
	if err != nil {
		a.t.Fatal(err)
	}
	return raw
}

// get answers request options with a signed assertion.
func (a *vAuthenticator) get(opts any) []byte {
	o := decodeOpts[requestOpts](a.t, opts)
	ad := a.authData(protocol.FlagUserPresent|protocol.FlagUserVerified, nil)
	cd := a.clientData("webauthn.get", o.PublicKey.Challenge)
	cdh := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		a.t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"id": b64(a.credID), "rawId": b64(a.credID), "type": "public-key",
		"response": map[string]any{
			"authenticatorData": b64(ad),
			"clientDataJSON":    b64(cd),
			"signature":         b64(sig),
			"userHandle":        b64(a.handle),
		},
	})
	if err != nil {
		a.t.Fatal(err)
	}
	return raw
}
