package dashboard

import "time"

// maxTimezoneLen bounds the caller-supplied zone name before it reaches the
// tz database lookup. The longest IANA name is 32 characters.
const maxTimezoneLen = 64

// parseLocation resolves an IANA zone name sent by the browser, falling back to
// UTC for anything unusable: a dashboard in UTC is still self-consistent, while
// an error would blank the page.
//
// "Local" is refused although time.LoadLocation accepts it — it means the
// server process's zone, which is exactly the hidden input this parameter
// exists to remove.
func parseLocation(name string) *time.Location {
	if name == "" || name == "Local" || len(name) > maxTimezoneLen {
		return time.UTC
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return time.UTC
	}
	return loc
}

// startOfDay returns the first instant of the civil day in loc. Out-of-range
// days normalize as in time.Date, so callers may pass day-n.
//
// time.Date alone is not enough where clocks change at midnight: it makes no
// promise about which side it returns, so it can land on the previous day (the
// midnight that was skipped) or on the second of two midnights.
func startOfDay(year int, month time.Month, day int, loc *time.Location) time.Time {
	y, m, d := time.Date(year, month, day, 12, 0, 0, 0, time.UTC).Date()
	t := time.Date(y, m, d, 0, 0, 0, 0, loc)
	if t.Day() != d {
		_, next := t.ZoneBounds()
		return next
	}
	start, _ := t.ZoneBounds()
	if start.IsZero() {
		return t
	}
	_, offBefore := start.Add(-time.Nanosecond).Zone()
	_, off := t.Zone()
	if first := t.Add(-time.Duration(offBefore-off) * time.Second); offBefore > off && first.Before(start) && first.Day() == d {
		return first
	}
	return t
}

// window is the single definition of time every dashboard metric uses. Cards,
// distributions and charts all read their bounds from here, so two figures that
// claim to cover the same period cannot disagree.
//
// Bounds are instants computed in Go rather than date arithmetic in SQL:
// created_at is TIMESTAMPTZ, so comparing it with an instant gives the same
// answer whatever zone the database session or this process runs in. They are
// kept in UTC because sqlite, used by the tests, compares them as text.
type window struct {
	loc   *time.Location
	days  int
	now   time.Time
	today time.Time // start of the current day
	start time.Time // start of the first of `days` days, today included
	end   time.Time // start of tomorrow, exclusive
	// prevStart opens the comparison period, which ends at start. It is as long
	// as the part of this window that has already elapsed: comparing a
	// half-finished today against a full day would show a drop every morning.
	prevStart time.Time
}

func newWindow(now time.Time, loc *time.Location, days int) window {
	w := window{loc: loc, days: days, now: now.UTC()}
	w.today = w.lastDays(1)
	w.start = w.lastDays(days)
	w.end = w.lastDays(0)
	w.prevStart = w.start.Add(-w.now.Sub(w.start))
	return w
}

// lastDays returns the start of the period covering n civil days, today
// included. n = 0 is the start of tomorrow.
func (w window) lastDays(n int) time.Time {
	y, m, d := w.now.In(w.loc).Date()
	return startOfDay(y, m, d-n+1, w.loc).UTC()
}

// dates lists the civil days of the window, oldest first.
func (w window) dates() []string {
	y, m, d := w.now.In(w.loc).Date()
	out := make([]string, 0, w.days)
	for i := w.days - 1; i >= 0; i-- {
		// UTC on purpose: this is calendar arithmetic on a date, not an instant.
		out = append(out, time.Date(y, m, d-i, 0, 0, 0, 0, time.UTC).Format(time.DateOnly))
	}
	return out
}
