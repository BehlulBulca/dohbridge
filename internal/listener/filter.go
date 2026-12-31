// Package listener owns the UDP and TCP DNS servers and the policy applied to
// each query before it reaches the upstream pool.
package listener

import "net/netip"

// allowedPrefixes are the sources this app answers. Everything else is dropped
// silently: a reply to an unauthenticated source is an amplification vector and
// advertises a resolver to the internet.
var allowedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// Allowed reports whether a query from addr may be answered.
//
// IPv4-mapped IPv6 is unmapped first, so ::ffff:192.168.1.2 is treated as the
// IPv4 address it represents.
func Allowed(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() {
		return false
	}
	for _, p := range allowedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
