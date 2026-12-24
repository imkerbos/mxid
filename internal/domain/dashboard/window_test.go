package dashboard

import (
	"strings"
	"testing"
	"time"
)

func mustLoc(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	if err != nil {
		t.Fatalf("load %s: %v", name, err)
	}
	return loc
}

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	ts, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return ts.UTC()
}

func TestParseLocation(t *testing.T) {
	for in, want := range map[string]string{
		"":                      "UTC",
		"UTC":                   "UTC",
		"Asia/Shanghai":         "Asia/Shanghai",
		"Not/AZone":             "UTC",
		"../../etc/passwd":      "UTC",
		"/etc/localtime":        "UTC",
		"UTC'; DROP TABLE x;--": "UTC",
		// The process's own zone must not leak in through its alias.
		"Local":                 "UTC",
		strings.Repeat("A", 65): "UTC",
	} {
		if got := parseLocation(in).String(); got != want {
			t.Errorf("parseLocation(%q) = %s, want %s", in, got, want)
		}
	}
}

// A civil day is not always 24 hours, and in some zones it does not start at
// 00:00 or has two of them.
func TestStartOfDay(t *testing.T) {
	for _, tc := range []struct {
		name, zone string
		y          int
		m          time.Month
		d          int
		want       string
	}{
		{"plain", "Asia/Shanghai", 2026, time.June, 15, "2026-06-14T16:00:00Z"},
		{"day of spring forward", "America/New_York", 2026, time.March, 8, "2026-03-08T05:00:00Z"},
		{"day after spring forward", "America/New_York", 2026, time.March, 9, "2026-03-09T04:00:00Z"},
		{"midnight skipped, east", "Asia/Beirut", 2021, time.March, 28, "2021-03-27T22:00:00Z"},
		{"midnight skipped, west", "America/Santiago", 2021, time.September, 5, "2021-09-05T04:00:00Z"},
		{"midnight twice, east", "Asia/Amman", 2021, time.October, 29, "2021-10-28T21:00:00Z"},
		{"midnight twice, west", "America/Havana", 2021, time.November, 7, "2021-11-07T04:00:00Z"},
		{"month underflow", "UTC", 2026, time.March, 0, "2026-02-28T00:00:00Z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := startOfDay(tc.y, tc.m, tc.d, mustLoc(t, tc.zone))
			if !got.Equal(mustTime(t, tc.want)) {
				t.Errorf("got %s, want %s", got.UTC().Format(time.RFC3339), tc.want)
			}
		})
	}
}

func TestWindow_SpansCivilDaysAcrossDST(t *testing.T) {
	// 2026-03-08 has 23 hours in New York.
	w := newWindow(mustTime(t, "2026-03-10T16:00:00Z"), mustLoc(t, "America/New_York"), 7)
	for name, tc := range map[string]struct{ got, want string }{
		"start": {w.start.Format(time.RFC3339), "2026-03-04T05:00:00Z"},
		"today": {w.today.Format(time.RFC3339), "2026-03-10T04:00:00Z"},
		"end":   {w.end.Format(time.RFC3339), "2026-03-11T04:00:00Z"},
		// As long as the elapsed part of the window, not a full seven days.
		"prevStart": {w.prevStart.Format(time.RFC3339), "2026-02-25T18:00:00Z"},
		"dates":     {strings.Join(w.dates(), " "), "2026-03-04 2026-03-05 2026-03-06 2026-03-07 2026-03-08 2026-03-09 2026-03-10"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %s, want %s", name, tc.got, tc.want)
		}
	}
}
