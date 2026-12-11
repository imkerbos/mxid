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
