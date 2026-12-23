package urlswap

import (
	"context"
	"testing"
)

const reqHost = "id.example.com:8080"

// allowSwap puts the process in development mode for one test.
func allowSwap(t *testing.T) {
	t.Helper()
	AllowLocalhostSwap(true)
	t.Cleanup(func() { AllowLocalhostSwap(false) })
}

// The one table behind the release guards and the swap: what is localhost is
// refused by the guard, swapped in development and left alone in release.
var localhostValues = map[string]string{ // value → swapped in development
	"http://localhost:3500":            "http://id.example.com:3500",
	"http://localhost":                 "http://id.example.com",
	"http://localhost:3500/a?b=c":      "http://id.example.com:3500/a?b=c",
	"http://LOCALHOST":                 "http://id.example.com",
	"HTTPS://LocalHost:3500":           "https://id.example.com:3500",
	"http://127.0.0.1:3500":            "http://id.example.com:3500",
	"http://127.0.0.2":                 "http://id.example.com",
	"http://[::1]:3500":                "http://id.example.com:3500",
	"http://[::1]":                     "http://id.example.com",
	"http://[::ffff:127.0.0.1]:3500":   "http://id.example.com:3500",
	"//localhost:3501":                 "//id.example.com:3501",
	"//127.0.0.1":                      "//id.example.com",
	"localhost":                        "id.example.com",
	"localhost:3500":                   "id.example.com:3500",
	"127.0.0.1:3500/x":                 "id.example.com:3500/x",
	"localhost/?u=https://example.org": "id.example.com/?u=https://example.org",
	" http://localhost:3500 ":          "http://id.example.com:3500",
	"http://localhost\n":               "http://id.example.com",
}

func TestLocalhostIsRefusedAndSwapped(t *testing.T) {
	for v, swapped := range localhostValues {
		t.Run(v, func(t *testing.T) {
			if !IsLocalhost(v) {
				t.Error("not recognised as localhost")
			}
			if AllowedInRelease(v) {
				t.Error("allowed in release")
			}
			if got := SwapLocalhostHost(v, reqHost); got != v {
				t.Errorf("swapped to %q although nothing allowed it", got)
			}
			allowSwap(t)
			if got := SwapLocalhostHost(v, reqHost); got != swapped {
				t.Errorf("swapped to %q in development, want %q", got, swapped)
			}
		})
	}
}

func TestOtherValuesAreNeverSwapped(t *testing.T) {
	allowSwap(t)
	for v, allowed := range map[string]bool{
		"https://id.example.org":              true,
		"http://192.0.2.10:8443":              true,
		"https://localhost.example.com":       true, // localhost only in the name
		"https://127.0.0.1.example.com":       true,
		"https://id.example.org/localhost":    true,
		"https://id.example.org/?u=localhost": true,
		"https://localhost@id.example.org":    true, // userinfo, not the host
		" https://id.example.org ":            true,
		// Not usable as a base URL whatever the host is.
		"":                     false,
		"   ":                  false,
		"id.example.org":       false,
		"//id.example.org":     false,
		"/portal":              false,
		"ftp://id.example.org": false,
		"javascript:alert(1)":  false,
		"https://":             false,
		"https:///portal":      false,
		"http://%zz":           false,
	} {
		t.Run(v, func(t *testing.T) {
			if IsLocalhost(v) {
				t.Error("recognised as localhost")
			}
			if got := AllowedInRelease(v); got != allowed {
				t.Errorf("AllowedInRelease = %v, want %v", got, allowed)
			}
			if got := SwapLocalhostHost(v, reqHost); got != v {
				t.Errorf("swapped to %q", got)
			}
		})
	}
}

func TestSwapHandlesTheRequestHost(t *testing.T) {
	allowSwap(t)
	for _, tc := range []struct{ base, reqHost, want string }{
		{"http://localhost:3500", "", "http://localhost:3500"},
		{"http://localhost:3500", "localhost:9999", "http://localhost:3500"},
		{"http://localhost:3500", "192.0.2.10", "http://192.0.2.10:3500"},
		{"http://localhost:3500", "[2001:db8::1]:80", "http://[2001:db8::1]:3500"},
		{"http://localhost", "[2001:db8::1]", "http://[2001:db8::1]"},
		{"http://[::1]:3500", "[::1]:3500", "http://[::1]:3500"},
	} {
		if got := SwapLocalhostHost(tc.base, tc.reqHost); got != tc.want {
			t.Errorf("SwapLocalhostHost(%q, %q) = %q, want %q", tc.base, tc.reqHost, got, tc.want)
		}
	}
}

// Resolve is what the protocol handlers call; stored values win over the
// defaults and are subject to the same switch.
func TestResolveFollowsTheSwitch(t *testing.T) {
	stored := func(context.Context) URLs {
		return URLs{Issuer: "http://localhost:3500", Console: "http://[::1]:3502"}
	}
	defaults := URLs{Issuer: "https://boot.example.com", Portal: "http://localhost:3501"}

	want := URLs{Issuer: "http://localhost:3500", Portal: "http://localhost:3501", Console: "http://[::1]:3502"}
	if got := Resolve(context.Background(), stored, defaults, reqHost); got != want {
		t.Errorf("without the switch: %+v, want %+v", got, want)
	}
	allowSwap(t)
	want = URLs{Issuer: "http://id.example.com:3500", Portal: "http://id.example.com:3501", Console: "http://id.example.com:3502"}
	if got := Resolve(context.Background(), stored, defaults, reqHost); got != want {
		t.Errorf("with the switch: %+v, want %+v", got, want)
	}
	// A logout landing follows no header, in either mode.
	if home, ok := PortalHome(context.Background(), stored, defaults); !ok || home != "http://localhost:3501/" {
		t.Errorf("PortalHome = %q, %v", home, ok)
	}
}
