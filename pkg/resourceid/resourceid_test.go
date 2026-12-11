package resourceid

import (
	"strings"
	"testing"
)

func TestValid(t *testing.T) {
	ok := []string{
		"https://mcp.example.com",
		"https://mcp.example.com/",
		"https://mcp.example.com/mcp",
		"http://localhost:8080/mcp",
	}
	bad := []string{
		"",
		"mcp.example.com",
		"/mcp",
		"urn:example:mcp",
		"ftp://mcp.example.com",
		"https://mcp.example.com/#frag",
		"https://mcp.example.com#",
		"https://user:pw@mcp.example.com",
		" https://mcp.example.com",
		"https://mcp.example.com/a b",
		"https:///nohost",
		"https://mcp.example.com/" + strings.Repeat("a", MaxLen),
	}
	for _, s := range ok {
		if !Valid(s) {
			t.Errorf("Valid(%q) = false, want true", s)
		}
	}
	for _, s := range bad {
		if Valid(s) {
			t.Errorf("Valid(%q) = true, want false", s)
		}
	}
}

func TestCanonical(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://mcp.example.com/mcp", "https://mcp.example.com/mcp"},
		{"HTTPS://MCP.Example.COM/mcp", "https://mcp.example.com/mcp"},
		{"https://MCP.example.com:8443", "https://mcp.example.com:8443"},
		{"https://mcp.example.com/MCP/Path?Q=V", "https://mcp.example.com/MCP/Path?Q=V"}, // path and query keep their case
		{"https://MCP.example.com?Q=V", "https://mcp.example.com?Q=V"},
		{"HTTP://[::1]:8080/X", "http://[::1]:8080/X"},
		{"not a uri", "not a uri"}, // invalid: untouched
		{"https://mcp.example.com/#frag", "https://mcp.example.com/#frag"},
	}
	for _, tc := range cases {
		if got := Canonical(tc.in); got != tc.want {
			t.Errorf("Canonical(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if !Equal("HTTPS://MCP.EXAMPLE.COM/mcp", "https://mcp.example.com/mcp") {
		t.Error("scheme/host case must not matter")
	}
	if Equal("https://mcp.example.com/MCP", "https://mcp.example.com/mcp") {
		t.Error("path case must matter")
	}
	if Equal("https://mcp.example.com/mcp", "https://mcp.example.com/mcp/") {
		t.Error("a trailing slash is a different resource")
	}
}
