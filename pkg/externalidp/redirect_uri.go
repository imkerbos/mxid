package externalidp

import (
	"fmt"
	"strings"
)

// buildRedirectURI assembles the OAuth redirect_uri an external IdP will call
// back on.
//
// The base URL comes from an admin-editable settings field, and providers match
// redirect_uri as an EXACT string against the one registered in their console.
// A trailing slash — the natural way to type a base URL — would produce
// "https://host//api/..." which is not "https://host/api/...", and the provider
// rejects the whole authorization request: Lark answers 20029, "redirect URI
// mismatch", which reads as a problem at their end rather than a stray
// character in a settings field. The OIDC issuer trims for the same reason.
//
// TrimRight, not TrimSuffix: a pasted value can carry more than one.
func buildRedirectURI(base, namespace, idpCode string) string {
	return fmt.Sprintf("%s/api/v1/%s/auth/external/%s/callback",
		strings.TrimRight(base, "/"), namespace, idpCode)
}
