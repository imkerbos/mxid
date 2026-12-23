package passkey

import (
	"context"
	"errors"
	"testing"

	"github.com/imkerbos/mxid/pkg/session"
)

func TestValidateRPIDOverride(t *testing.T) {
	const portal = "id.example.com"
	cases := []struct {
		in string
		ok bool
	}{
		{"", true},
		{"id.example.com", true},
		{"example.com", true},
		{"com", false},
		{"Example.com", false},
		{" example.com", false},
		{"https://example.com", false},
		{"example.com:443", false},
		{"example.com/path", false},
		{"*.example.com", false},
		{".example.com", false},
		{"example.com.", false},
		{"ample.com", false},
		{"other.example.com", false},
		{"sub.id.example.com", false},
		{"example.org", false},
		{"10.0.0.1", false},
		{"exa..mple.com", false},
	}
	for _, c := range cases {
		err := ValidateRPIDOverride(c.in, portal)
		if (err == nil) != c.ok {
			t.Errorf("ValidateRPIDOverride(%q) err=%v, want ok=%v", c.in, err, c.ok)
		}
		if err != nil && !errors.Is(err, ErrRPIDInvalid) {
			t.Errorf("%q: err %v is not ErrRPIDInvalid", c.in, err)
		}
	}
	// A single-label portal host (localhost) may be its own RP ID.
	if err := ValidateRPIDOverride("localhost", "localhost"); err != nil {
		t.Errorf("localhost: %v", err)
	}
	if err := ValidateRPIDOverride("example.com", ""); err == nil {
		t.Error("an unusable portal host must reject any override")
	}
}

func TestResolveOrigins(t *testing.T) {
	src := func(portal, console string) RPSource {
		return RPSource{
			PortalURL:  func(context.Context) string { return portal },
			ConsoleURL: func(context.Context) string { return console },
		}
	}
	rp, err := src("https://id.example.com/portal", "https://id.example.com/console").Resolve(context.Background(), session.NamespaceConsole)
	if err != nil || rp.ID != "id.example.com" || len(rp.Origins) != 1 || rp.Origins[0] != "https://id.example.com" {
		t.Fatalf("console same host: %+v %v", rp, err)
	}
	rp, err = src("http://localhost:5173", "http://localhost:5174").Resolve(context.Background(), session.NamespacePortal)
	if err != nil || rp.ID != "localhost" || rp.Origins[0] != "http://localhost:5173" {
		t.Fatalf("localhost: %+v %v", rp, err)
	}
	if _, err := src("http://127.0.0.1:5173", "").Resolve(context.Background(), session.NamespacePortal); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("http loopback IP: %v", err)
	}
	if _, err := src("https://id.example.com", "https://id.example.com.evil.test").Resolve(context.Background(), session.NamespaceConsole); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("console suffix trick: %v", err)
	}
	if _, err := src("https://id.example.com", "https://id.example.com").Resolve(context.Background(), "mxid:session:other"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unknown namespace: %v", err)
	}
}
