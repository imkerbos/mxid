package externalidp

import (
	"strings"
	"testing"
)

// Providers match redirect_uri as an exact string against the value registered
// in their console, so a trailing slash on the admin-configured base URL breaks
// the entire login: Lark answers 20029, "redirect URI mismatch", which points
// the operator at their Lark configuration rather than at the stray character
// in a settings field that actually caused it.
//
// The base URL is free text in an admin form and a trailing slash is the
// natural way to type one, so this input is expected rather than exotic.
func TestBuildRedirectURI(t *testing.T) {
	const want = "https://sso.example.com/api/v1/portal-public/auth/external/lark/callback"

	for _, base := range []string{
		"https://sso.example.com",
		"https://sso.example.com/",
		"https://sso.example.com//",
	} {
		if got := buildRedirectURI(base, "portal-public", "lark"); got != want {
			t.Errorf("buildRedirectURI(%q) = %q, want %q", base, got, want)
		}
	}
}

// Both namespaces build the same shape; the console callback lives on its own
// path and must be trimmed identically.
func TestBuildRedirectURIConsoleNamespace(t *testing.T) {
	got := buildRedirectURI("https://sso.example.com/", "console-public", "lark")
	const want = "https://sso.example.com/api/v1/console-public/auth/external/lark/callback"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// The scheme's own "//" must survive — trimming the wrong end would corrupt
// every URL rather than fix one.
func TestBuildRedirectURIKeepsTheScheme(t *testing.T) {
	got := buildRedirectURI("https://sso.example.com/", "portal-public", "lark")
	if !strings.HasPrefix(got, "https://") {
		t.Fatalf("scheme mangled: %q", got)
	}
	if strings.Contains(strings.TrimPrefix(got, "https://"), "//") {
		t.Errorf("double slash in the path: %q", got)
	}
}
