package externalidp

import (
	"context"
	"fmt"
	"strings"
)

// Callback namespaces: the console and portal login flows each own one.
const (
	consoleCallbackNamespace = "console-public"
	portalCallbackNamespace  = "portal-public"
)

// externalURLsFunc matches the URLProvider the handlers are built with
// (registry.ExternalURLsFunc at the seam).
type externalURLsFunc = func(ctx context.Context, tenantID int64) (issuer, portal, console string)

// callbackBase resolves the backend base URL every external-IdP callback is
// built on: the admin-configured issuer (settings, read per request) when set,
// else the boot-time base URL.
//
// It is the single source for both what the login flows send as redirect_uri
// and what the console shows the admin to register upstream. Those used to be
// derived separately, and a console served from another origin than the
// configured one showed an address the provider then rejected on every login.
func callbackBase(ctx context.Context, provider externalURLsFunc, tenantID int64, bootBase string) string {
	if provider != nil {
		if issuer, _, _ := provider(ctx, tenantID); issuer != "" {
			return issuer
		}
	}
	return bootBase
}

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
//
// idpCode is inserted verbatim (no escaping); the console's callback-URL
// template relies on that to substitute the code client-side.
func buildRedirectURI(base, namespace, idpCode string) string {
	return fmt.Sprintf("%s/api/v1/%s/auth/external/%s/callback",
		strings.TrimRight(base, "/"), namespace, idpCode)
}
