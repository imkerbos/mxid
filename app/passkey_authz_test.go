package app

import (
	"errors"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/imkerbos/mxid/internal/domain/passkey"
)

// The admin passkey routes sit behind the deny-by-default console gateway: a
// route missing from consoleProtectedRoutes 403s for everyone, and one listed
// without its authz.Require would be open to any console session. Mount the
// real handler and check every admin route is declared.
func TestPasskeyAdminRoutesAreProtected(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	passkey.NewAdminHandler(nil, nil, nil).Register(r.Group("/api/v1/console"))

	declared := map[[2]string]bool{}
	for _, d := range consoleProtectedRoutes {
		declared[d] = true
	}
	routes := r.Routes()
	if len(routes) != 2 {
		t.Fatalf("admin passkey routes = %d, want 2 (list + delete); update this test", len(routes))
	}
	for _, ri := range routes {
		if !declared[[2]string{ri.Method, ri.Path}] {
			t.Errorf("%s %s is not in consoleProtectedRoutes", ri.Method, ri.Path)
		}
	}
}

// Saving a portal URL re-checks the stored passkey_rp_id against it, with the
// same boot-config fallback the relying party uses.
func TestPasskeyRPIDFitsPortal(t *testing.T) {
	const boot = "https://id.example.com"
	for _, tc := range []struct {
		override, portal string
		ok               bool
	}{
		{"", "https://anything.example.org", true},
		{"example.com", "https://id.example.com", true},
		{"example.com", "https://id.example.com:443/portal", true},
		{"example.com", "", true}, // empty setting: the boot URL decides
		{"example.com", "https://id.example.org", false},
		{"id.example.com", "https://login.example.com", false},
		{"example.com", "not a url", false},
	} {
		err := passkeyRPIDFitsPortal(tc.override, tc.portal, boot)
		if (err == nil) != tc.ok {
			t.Errorf("override %q, portal %q: %v, want ok=%v", tc.override, tc.portal, err, tc.ok)
		}
		if err != nil && !errors.Is(err, passkey.ErrRPIDInvalid) {
			t.Errorf("override %q, portal %q: %v is not ErrRPIDInvalid", tc.override, tc.portal, err)
		}
	}
}
