package saml

import (
	"errors"
	"time"
)

// Bounds for session_ttl, in seconds. 0 means "do not send SessionNotOnOrAfter".
// The ceiling is the longest session the SPs this matters for accept (AWS IAM
// Identity Center caps its access-portal session at 90 days); the floor keeps a
// typo from signing users out of the SP minutes after they arrive.
const (
	MinSessionTTL = 300
	MaxSessionTTL = 90 * 24 * 60 * 60
)

// ErrBadSessionTTL is returned for a session_ttl outside 0 or the bounds above.
var ErrBadSessionTTL = errors.New("session_ttl must be 0 (not sent) or 300-7776000 seconds")

// ValidateSessionTTL checks an admin-configured session_ttl.
func ValidateSessionTTL(v int) error {
	if v == 0 || (v >= MinSessionTTL && v <= MaxSessionTTL) {
		return nil
	}
	return ErrBadSessionTTL
}

// sessionNotOnOrAfter is the SessionNotOnOrAfter to put on the AuthnStatement:
// now + ttl, but never later than the MXID login it was issued from, so the SP
// session cannot outlive the IdP session that vouched for it. ok is false when
// the attribute must be omitted (ttl <= 0 — the opt-out, and what a value stored
// before validation existed degrades to). A ttl stored above the ceiling is
// clamped rather than trusted.
func sessionNotOnOrAfter(ttlSeconds int, now, loginExpiresAt time.Time) (time.Time, bool) {
	if ttlSeconds <= 0 {
		return time.Time{}, false
	}
	ttlSeconds = min(ttlSeconds, MaxSessionTTL)
	exp := now.Add(time.Duration(ttlSeconds) * time.Second)
	if !loginExpiresAt.IsZero() && loginExpiresAt.Before(exp) {
		exp = loginExpiresAt
	}
	return exp.UTC(), true
}
