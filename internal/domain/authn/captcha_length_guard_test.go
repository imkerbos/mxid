package authn

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The server raised captchaLength to 6 while both login inputs kept
// maxLength={5}: the last character could not be typed, so every captcha
// answer failed and users refreshed straight into the issuance limit. The
// frontend now reads one shared constant; this pins it to the Go value and
// pins both inputs to the constant.
func TestCaptchaLengthMatchesTheFrontend(t *testing.T) {
	root := captchaRepoRoot(t)

	src := readRepoFile(t, root, "web/packages/shared/src/api/auth.ts")
	m := regexp.MustCompile(`export const CAPTCHA_LENGTH\s*=\s*(\d+)`).FindStringSubmatch(src)
	if m == nil {
		t.Fatal("web/packages/shared/src/api/auth.ts no longer exports CAPTCHA_LENGTH")
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		t.Fatalf("bad CAPTCHA_LENGTH %q: %v", m[1], err)
	}
	if n != captchaLength {
		t.Errorf("frontend CAPTCHA_LENGTH = %d, server captchaLength = %d", n, captchaLength)
	}

	for _, page := range []string{
		"web/apps/portal/src/pages/login/index.tsx",
		"web/apps/console/src/pages/login/index.tsx",
	} {
		if !strings.Contains(readRepoFile(t, root, page), "maxLength={CAPTCHA_LENGTH}") {
			t.Errorf("%s: captcha input is not capped by CAPTCHA_LENGTH", page)
		}
	}
}

func readRepoFile(t *testing.T, root, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

func captchaRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, statErr := os.Stat(filepath.Join(dir, "go.mod")); statErr == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not locate go.mod from %s", dir)
		}
		dir = parent
	}
}
