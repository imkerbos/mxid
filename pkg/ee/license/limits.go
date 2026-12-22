package license

// CE has no user limit. A lapsed EE license loses EE features but is not
// capped either: only an active license that carries a signed MaxUsers limits
// the user count.

// UserCap returns the effective max user count: the license's MaxUsers while
// the license is live, else 0. A return of 0 means unlimited.
func (m *Manager) UserCap() int {
	if m.live() {
		return m.MaxUsers() // 0 = unlimited
	}
	return 0 // CE / expired: unlimited
}
