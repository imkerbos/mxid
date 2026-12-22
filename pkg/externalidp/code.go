package externalidp

import (
	"errors"
	"fmt"
	"regexp"
)

// ErrInvalidIDPCode rejects an IdP code that cannot be a callback path segment.
var ErrInvalidIDPCode = errors.New("invalid external idp code")

// idpCodePattern follows the group-code rule (internal/domain/group/code.go):
// lowercase letters, digits, hyphen and underscore, starting with a letter or
// digit, plus the 64-character column limit.
//
// The code is inserted verbatim into the redirect_uri path (buildRedirectURI)
// and matched as a Gin route param, and providers compare redirect_uri as an
// exact string. A `/`, `?`, `#` or space breaks the address, `{code}` collides
// with the console's template placeholder, and an uppercase variant is a
// different path from the one the admin registered upstream.
var idpCodePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// ValidateIDPCode checks a code against idpCodePattern.
//
// Create only: rows stored before the rule existed keep their code (it is
// immutable) and must keep listing, updating and signing in.
func ValidateIDPCode(code string) error {
	if idpCodePattern.MatchString(code) {
		return nil
	}
	return fmt.Errorf(
		"%w: use up to 64 lowercase letters, digits, hyphen or underscore, starting with a letter or digit (got %q)",
		ErrInvalidIDPCode, code,
	)
}
