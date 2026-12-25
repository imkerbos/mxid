package license

// What happens to a license AFTER it loads: expiry taking effect in a running
// process, the grace period, and which embedded key a token may be verified
// against. Before this, validity was decided once at load, so an expired
// license kept every EE gate open until the process restarted.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

// movingClock is a clock a test advances by hand.
type movingClock struct{ t time.Time }

func (c *movingClock) now() time.Time { return c.t }

func TestLicenseLapsesWhileRunning(t *testing.T) {
	pub, priv := testKeys(t)
	issued := time.Unix(1_700_000_000, 0)
	exp := issued.Add(365 * 24 * time.Hour)
	graceEnd := exp.Add(DefaultGraceDays * 24 * time.Hour)
	tok := mustSign(t, priv, Payload{Customer: "ACME", MaxUsers: 5000, ExpiresAt: exp.Unix()})

	clk := &movingClock{t: issued}
	m := loadResolved(singleKey(pub), tok, issued, clk.now)

	type want struct {
		ee      bool
		state   string
		inGrace bool
		cap     int
		loadErr error
	}
	steps := []struct {
		name string
		at   time.Time
		want want
	}{
		{"before expiry", exp.Add(-time.Hour), want{true, "ee", false, 5000, nil}},
		{"the expiry second", exp, want{true, "ee", false, 5000, nil}},
		{"one second into grace", exp.Add(time.Second), want{true, "ee", true, 5000, nil}},
		{"last grace second", graceEnd, want{true, "ee", true, 5000, nil}},
		{"past grace", graceEnd.Add(time.Second), want{false, "expired", false, 0, ErrExpired}},
	}
	for _, s := range steps {
		t.Run(s.name, func(t *testing.T) {
			clk.t = s.at // same Manager throughout: nothing reloads it
			if m.IsEE() != s.want.ee {
				t.Errorf("IsEE = %v, want %v", m.IsEE(), s.want.ee)
			}
			if got := m.Edition() == EditionEE; got != s.want.ee {
				t.Errorf("Edition = %q", m.Edition())
			}
			if m.State() != s.want.state {
				t.Errorf("State = %q, want %q", m.State(), s.want.state)
			}
			if m.InGrace() != s.want.inGrace {
				t.Errorf("InGrace = %v, want %v", m.InGrace(), s.want.inGrace)
			}
			if m.Has(FeatureExternalIDP) != s.want.ee {
				t.Errorf("Has = %v, want %v", m.Has(FeatureExternalIDP), s.want.ee)
			}
			if (len(m.EnabledFeatures()) > 0) != s.want.ee {
				t.Errorf("EnabledFeatures = %v", m.EnabledFeatures())
			}
			if m.UserCap() != s.want.cap {
				t.Errorf("UserCap = %d, want %d", m.UserCap(), s.want.cap)
			}
			if !errors.Is(m.LoadErr(), s.want.loadErr) {
				t.Errorf("LoadErr = %v, want %v", m.LoadErr(), s.want.loadErr)
			}
		})
	}
}

func TestPerpetualLicenseNeverLapses(t *testing.T) {
	pub, priv := testKeys(t)
	issued := time.Unix(1_700_000_000, 0)
	clk := &movingClock{t: issued}
	m := loadResolved(singleKey(pub), mustSign(t, priv, Payload{Customer: "ACME"}), issued, clk.now)

	clk.t = issued.Add(50 * 365 * 24 * time.Hour)
	if !m.IsEE() || m.InGrace() {
		t.Fatalf("perpetual license: IsEE=%v InGrace=%v", m.IsEE(), m.InGrace())
	}
	if _, ok := m.DaysLeft(); ok {
		t.Fatal("a perpetual license has no countdown")
	}
	if !m.GraceEndsAt().IsZero() {
		t.Fatalf("GraceEndsAt = %v, want zero", m.GraceEndsAt())
	}
}

func TestDaysLeft(t *testing.T) {
	pub, priv := testKeys(t)
	issued := time.Unix(1_700_000_000, 0)
	exp := issued.Add(100 * 24 * time.Hour)
	graceEnd := exp.Add(DefaultGraceDays * 24 * time.Hour)
	clk := &movingClock{t: issued}
	m := loadResolved(singleKey(pub), mustSign(t, priv, Payload{ExpiresAt: exp.Unix()}), issued, clk.now)

	cases := []struct {
		name string
		at   time.Time
		days int
		ok   bool
	}{
		{"exactly 30 days out", exp.Add(-30 * 24 * time.Hour), 30, true},
		{"a partial day rounds up", exp.Add(-time.Minute), 1, true},
		{"at expiry", exp, 0, true},
		// In grace the countdown is to the end of grace: that is when EE stops.
		{"first grace second counts the whole grace", exp.Add(time.Second), DefaultGraceDays, true},
		{"last grace day", graceEnd.Add(-time.Hour), 1, true},
		{"lapsed has no countdown", graceEnd.Add(time.Second), 0, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			clk.t = c.at
			days, ok := m.DaysLeft()
			if days != c.days || ok != c.ok {
				t.Fatalf("DaysLeft = %d, %v; want %d, %v", days, ok, c.days, c.ok)
			}
		})
	}
	if _, ok := CE().DaysLeft(); ok {
		t.Fatal("CE has no countdown")
	}
	var nilM *Manager
	if _, ok := nilM.DaysLeft(); ok || nilM.InGrace() {
		t.Fatal("a nil Manager must answer as CE")
	}
}

// twoKeys is a binary embedding a commercial key under "" and a trial-only key
// under "trial-1".
func twoKeys(commercial, trial ed25519.PublicKey) keyResolver {
	return func(kid string) (ed25519.PublicKey, bool, error) {
		switch kid {
		case "":
			return commercial, false, nil
		case "trial-1":
			return trial, true, nil
		}
		return nil, false, ErrUnknownKey
	}
}

func TestKeySelection(t *testing.T) {
	comPub, comPriv := testKeys(t)
	triPub, triPriv := otherKeys(t)
	resolve := twoKeys(comPub, triPub)
	now := time.Unix(1_700_000_000, 0)

	t.Run("a token with no kid verifies against the default key", func(t *testing.T) {
		p, err := verifyResolved(resolve, mustSign(t, comPriv, Payload{Customer: "OLD"}), now)
		if err != nil || p.Customer != "OLD" {
			t.Fatalf("p=%+v err=%v", p, err)
		}
	})
	t.Run("a trial token verifies against the key it names", func(t *testing.T) {
		tok := mustSign(t, triPriv, Payload{Customer: "T", KeyID: "trial-1", Kind: KindTrial, LicenseID: "L-1"})
		p, err := verifyResolved(resolve, tok, now)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		m := managerFor(p)
		m.now = func() time.Time { return now }
		if m.Kind() != KindTrial || m.LicenseID() != "L-1" || !m.Has(FeatureExternalIDP) {
			t.Fatalf("kind=%q lid=%q", m.Kind(), m.LicenseID())
		}
	})
	t.Run("an unknown kid is refused", func(t *testing.T) {
		tok := mustSign(t, comPriv, Payload{KeyID: "no-such-key"})
		if _, err := verifyResolved(resolve, tok, now); !errors.Is(err, ErrUnknownKey) {
			t.Fatalf("err = %v, want ErrUnknownKey", err)
		}
	})
	// kid only selects a key; it cannot make the wrong key acceptable.
	t.Run("naming a key you cannot sign for fails the signature", func(t *testing.T) {
		tok := mustSign(t, triPriv, Payload{Customer: "X"}) // trial key, claims the default
		if _, err := verifyResolved(resolve, tok, now); !errors.Is(err, ErrSignature) {
			t.Fatalf("err = %v, want ErrSignature", err)
		}
		tok = mustSign(t, comPriv, Payload{KeyID: "trial-1", Kind: KindTrial})
		if _, err := verifyResolved(resolve, tok, now); !errors.Is(err, ErrSignature) {
			t.Fatalf("err = %v, want ErrSignature", err)
		}
	})
	// The point of a separate trial key: leaking it must not mint commercial
	// licenses.
	t.Run("a trial-only key cannot issue a commercial license", func(t *testing.T) {
		for _, kind := range []string{"", "commercial", "Trial"} {
			tok := mustSign(t, triPriv, Payload{KeyID: "trial-1", Kind: kind})
			if _, err := verifyResolved(resolve, tok, now); !errors.Is(err, ErrKeyScope) {
				t.Fatalf("kind %q: err = %v, want ErrKeyScope", kind, err)
			}
		}
	})
	t.Run("the embedded resolver refuses an unknown kid", func(t *testing.T) {
		if _, _, err := embeddedKey("no-such-key"); !errors.Is(err, ErrUnknownKey) {
			t.Fatalf("err = %v, want ErrUnknownKey", err)
		}
	})
}

// currentKeyFingerprint is the SHA-256 of the 2026-12 public key. Pinned here so
// that swapping the embedded constant, or bringing the original key back, fails.
const currentKeyFingerprint = "ddcc3b6fb21671b085cfb75ab039241d63e50a8403ee521efe56f48cbed23bf6"

// Selection as shipped: the current key for its own kid and for no kid, and
// nothing at all for any other kid.
func TestEmbeddedKeySelection(t *testing.T) {
	for _, kid := range []string{"", "2026-12"} {
		pub, trialOnly, err := embeddedKey(kid)
		if err != nil {
			t.Fatalf("embeddedKey(%q): %v", kid, err)
		}
		if sum := sha256.Sum256(pub); hex.EncodeToString(sum[:]) != currentKeyFingerprint {
			t.Errorf("embeddedKey(%q) is not the 2026-12 key", kid)
		}
		if trialOnly {
			t.Errorf("embeddedKey(%q) must not be trial-only", kid)
		}
	}
	for _, kid := range []string{"2026-11", "2026-12 ", " ", "legacy", "no-such-key"} {
		if pub, _, err := embeddedKey(kid); !errors.Is(err, ErrUnknownKey) || pub != nil {
			t.Errorf("embeddedKey(%q): err = %v, key returned = %v; want ErrUnknownKey and no key", kid, err, pub != nil)
		}
	}
}

// Which tokens the shipped selection accepts. The vendor's private keys are not
// here, so a test key stands in for the current one; which kid reaches it is
// still decided by embeddedKey.
func TestOnlyTheCurrentKeyIsAccepted(t *testing.T) {
	curPub, curPriv := testKeys(t)
	_, oldPriv := otherKeys(t)
	resolve := func(kid string) (ed25519.PublicKey, bool, error) {
		_, trialOnly, err := embeddedKey(kid)
		if err != nil {
			return nil, false, err
		}
		return curPub, trialOnly, nil
	}
	now := time.Unix(1_700_000_000, 0)

	for _, c := range []struct {
		name string
		priv ed25519.PrivateKey
		kid  string
		want error
	}{
		{"current key, its kid", curPriv, "2026-12", nil},
		{"current key, no kid", curPriv, "", nil},
		{"current key, another kid", curPriv, "2026-06", ErrUnknownKey},
		{"old key, no kid", oldPriv, "", ErrSignature},
		{"old key, claiming the current kid", oldPriv, "2026-12", ErrSignature},
		{"old key, another kid", oldPriv, "2026-06", ErrUnknownKey},
	} {
		t.Run(c.name, func(t *testing.T) {
			tok := mustSign(t, c.priv, Payload{Customer: "ACME", KeyID: c.kid})
			m := loadResolved(resolve, tok, now, func() time.Time { return now })
			if !errors.Is(m.LoadErr(), c.want) || m.IsEE() != (c.want == nil) {
				t.Fatalf("LoadErr = %v, IsEE = %v; want %v", m.LoadErr(), m.IsEE(), c.want)
			}
			// Through the real entry point no test key is trusted, whatever the kid.
			if m := Load(tok, now); m.IsEE() || m.LoadErr() == nil {
				t.Fatalf("Load accepted a token signed by a test key (kid %q)", c.kid)
			}
		})
	}
}

// The key id is read before the signature is checked, so what gets decoded
// there must be bounded.
func TestOversizedTokenIsRefusedBeforeDecoding(t *testing.T) {
	pub, _ := testKeys(t)
	now := time.Unix(1_700_000_000, 0)
	huge := strings.Repeat("A", maxTokenLen) + ".AAAA"

	if _, err := peekKeyID(huge); !errors.Is(err, ErrMalformed) {
		t.Fatalf("peekKeyID = %v, want ErrMalformed", err)
	}
	if _, err := verifyWith(pub, huge, now); !errors.Is(err, ErrMalformed) {
		t.Fatalf("verifyWith = %v, want ErrMalformed", err)
	}
	if m := Load(huge, now); m.IsEE() || !errors.Is(m.LoadErr(), ErrMalformed) {
		t.Fatalf("Load: IsEE=%v LoadErr=%v", m.IsEE(), m.LoadErr())
	}
}
