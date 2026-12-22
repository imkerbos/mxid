package externalidp

import "testing"

// originOf must reduce any configured frontend URL to its scheme://host origin,
// so the absolute login/failure paths (which already carry the SPA mount prefix,
// e.g. /admin/login) aren't appended to a base that also has a path — the
// "/admin/admin/login" double-prefix that bounced external-IdP callbacks.
func TestOriginOf(t *testing.T) {
	cases := map[string]string{
		"https://sso.example.com":         "https://sso.example.com",
		"https://sso.example.com/admin":   "https://sso.example.com",
		"https://sso.example.com/admin/":  "https://sso.example.com",
		"http://localhost:3500/admin":     "http://localhost:3500",
		"https://sso.example.com/a/b?c=d": "https://sso.example.com",
		// Non-absolute / unparseable → returned as-is (fail-safe).
		"":       "",
		"/admin": "/admin",
	}
	for in, want := range cases {
		if got := originOf(in); got != want {
			t.Errorf("originOf(%q) = %q, want %q", in, got, want)
		}
	}
}
