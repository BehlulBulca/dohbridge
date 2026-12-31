package netinfo

import (
	"math"
	"net/netip"
	"regexp"
)

// Windows interface types (IFTYPE values).
const (
	ifTypeEthernet  = 6
	ifTypeLoopback  = 24
	ifTypeIEEE80211 = 71
	ifTypeTunnel    = 131
)

// virtualAdapter matches adapters that present private-looking addresses but
// do not reach the user's LAN. Windows hosts often have VMware, Hyper-V,
// Radmin VPN, Tailscale, and Bluetooth adapters competing with the real LAN interface.
var virtualAdapter = regexp.MustCompile(`(?i)vmware|virtualbox|hyper-v|vethernet|default switch|tailscale|radmin|wireguard|wiresock|zerotier|hamachi|npcap|bluetooth|loopback|vpn|\btap\b|\btun\d`)

// Adapter is the subset of a Windows adapter the selection needs.
type Adapter struct {
	IfIndex     int
	Name        string
	Description string
	IfType      int
	Up          bool
	HasGateway  bool
	Addrs       []netip.Prefix
	Metric      int
}

// SelectFrom picks the adapter whose address the console should be pointed at.
// It is pure so the scoring rules can be tested against fixtures.
func SelectFrom(adapters []Adapter, defaultIndex int) (Selection, error) {
	var (
		best       Selection
		bestScore  = -1
		bestMetric = math.MaxInt
		found      bool
	)

	for _, a := range adapters {
		score, prefix, reasons, ok := evaluate(a, defaultIndex)
		if !ok {
			continue
		}
		if score > bestScore || (score == bestScore && a.Metric < bestMetric) {
			best = Selection{
				IfIndex: a.IfIndex,
				Name:    a.Name,
				Addr:    prefix.Addr(),
				Prefix:  prefix,
				Reasons: reasons,
			}
			bestScore = score
			bestMetric = a.Metric
			found = true
		}
	}

	if !found {
		return Selection{}, ErrNoSuitableInterface
	}
	return best, nil
}

// evaluate scores one adapter. ok is false when the adapter must be rejected.
func evaluate(a Adapter, defaultIndex int) (score int, prefix netip.Prefix, reasons []string, ok bool) {
	if !a.Up {
		return 0, netip.Prefix{}, nil, false
	}
	if a.IfType == ifTypeLoopback || a.IfType == ifTypeTunnel {
		return 0, netip.Prefix{}, nil, false
	}
	if virtualAdapter.MatchString(a.Name) || virtualAdapter.MatchString(a.Description) {
		return 0, netip.Prefix{}, nil, false
	}

	// Only a private IPv4 address is useful: it is what the console can reach
	// and what the listener is willing to answer.
	var private []netip.Prefix
	for _, p := range a.Addrs {
		addr := p.Addr()
		if !addr.Is4() || addr.IsLinkLocalUnicast() {
			continue
		}
		if addr.IsPrivate() {
			private = append(private, p)
		}
	}
	if len(private) == 0 {
		return 0, netip.Prefix{}, nil, false
	}

	prefix = private[0]
	for _, p := range private {
		if p.Bits() > prefix.Bits() {
			prefix = p
		}
	}

	score = 100
	reasons = append(reasons, "private IPv4 "+prefix.String())

	if a.IfIndex == defaultIndex {
		score += 1000
		reasons = append(reasons, "default route")
	}
	if a.HasGateway {
		score += 300
		reasons = append(reasons, "gateway")
	}
	if a.IfType == ifTypeEthernet || a.IfType == ifTypeIEEE80211 {
		score += 200
		reasons = append(reasons, "ethernet/wifi")
	}
	if prefix.Bits() >= 24 {
		score += 50
		reasons = append(reasons, "subnet /24 or narrower")
	}

	return score, prefix, reasons, true
}
