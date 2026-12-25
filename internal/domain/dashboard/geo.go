package dashboard

import (
	"context"
	"net/netip"
	"sort"

	"github.com/imkerbos/mxid/pkg/event"
	"gorm.io/gorm"
)

const (
	geoTopLimit = 8
	geoPrivate  = "private"
	geoUnknown  = "unknown"
	// geoIPLimit bounds how many distinct addresses are fetched to classify the
	// sign-ins without a country. The busiest come first; whatever lies beyond
	// stays "unknown".
	geoIPLimit = 1000
)

// carrierNAT is RFC 6598 shared address space, which netip.Addr.IsPrivate
// leaves out.
var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

// isInternalIP reports whether ip can only be a source inside somebody's own
// network, where no GeoIP database will ever have a country for it.
func isInternalIP(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || carrierNAT.Contains(addr)
}

// geoTop groups successful logins by country. Those without one are split into
// internal sources and genuinely unknown ones: on an internal-only deployment
// everything used to land in "unknown", which reads as a fault. The addresses
// are classified here because the ip column is free text.
func (s *Service) geoTop(ctx context.Context, tenantID int64, w window) ([]NameValue, error) {
	logins := func() *gorm.DB {
		return s.db.WithContext(ctx).Table("mxid_audit_log").
			Where("tenant_id = ? AND event_type = ? AND created_at >= ? AND created_at < ?",
				tenantID, event.LoginSuccess, w.start, w.end)
	}
	const noCountry = "COALESCE(geo_country, '') = ''"

	out := []NameValue{}
	if err := logins().Select("geo_country AS name, count(*) AS value").
		Where("geo_country <> ''").
		Group("geo_country").Order("value DESC, name").Limit(geoTopLimit).Scan(&out).Error; err != nil {
		return nil, err
	}
	var rest int64
	if err := logins().Where(noCountry).Count(&rest).Error; err != nil {
		return nil, err
	}
	var byIP []NameValue
	if err := logins().Select("ip AS name, count(*) AS value").
		Where(noCountry + " AND ip <> ''").
		Group("ip").Order("value DESC, name").Limit(geoIPLimit).Scan(&byIP).Error; err != nil {
		return nil, err
	}
	var internal int64
	for _, r := range byIP {
		if isInternalIP(r.Name) {
			internal += r.Value
		}
	}
	if internal > 0 {
		out = append(out, NameValue{Name: geoPrivate, Value: internal})
	}
	if rest > internal {
		out = append(out, NameValue{Name: geoUnknown, Value: rest - internal})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Value > out[j].Value })
	return out[:min(len(out), geoTopLimit)], nil
}
