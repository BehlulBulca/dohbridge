package netinfo

import (
	"net/netip"
	"strings"
	"testing"
)

func prefix(s string) netip.Prefix {
	return netip.MustParsePrefix(s)
}

// sampleAdapters models a typical Windows host with virtual adapters alongside Ethernet.
func sampleAdapters() []Adapter {
	return []Adapter{
		{
			IfIndex: 9, Name: "Ethernet", Description: "Realtek PCIe GbE Family Controller",
			IfType: ifTypeEthernet, Up: true, HasGateway: true,
			Addrs:  []netip.Prefix{prefix("192.168.1.4/24")},
			Metric: 0,
		},
		{
			IfIndex: 20, Name: "VMware Network Adapter VMnet8",
			IfType: ifTypeEthernet, Up: true,
			Addrs:  []netip.Prefix{prefix("192.168.70.1/24")},
			Metric: 288,
		},
		{
			IfIndex: 21, Name: "VMware Network Adapter VMnet1",
			IfType: ifTypeEthernet, Up: true,
			Addrs:  []netip.Prefix{prefix("192.168.177.1/24")},
			Metric: 288,
		},
		{
			IfIndex: 22, Name: "vEthernet (Default Switch)",
			IfType: ifTypeEthernet, Up: true,
			Addrs:  []netip.Prefix{prefix("172.31.32.1/20")},
			Metric: 5000,
		},
		{
			IfIndex: 23, Name: "Radmin VPN",
			IfType: ifTypeEthernet, Up: true, HasGateway: true,
			Addrs:  []netip.Prefix{prefix("26.0.0.1/8")},
			Metric: 9256,
		},
		{
			IfIndex: 24, Name: "Tailscale",
			IfType: ifTypeTunnel, Up: true,
			Addrs:  []netip.Prefix{prefix("100.64.1.2/32")},
			Metric: 5000,
		},
		{
			IfIndex: 25, Name: "Bluetooth Network Connection",
			IfType: ifTypeEthernet, Up: true,
			Addrs:  []netip.Prefix{prefix("169.254.74.225/16")},
			Metric: 5000,
		},
		{
			IfIndex: 1, Name: "Loopback Pseudo-Interface 1",
			IfType: ifTypeLoopback, Up: true,
			Addrs:  []netip.Prefix{prefix("127.0.0.1/8")},
			Metric: 75,
		},
	}
}

func TestSelectFromPrefersDefaultRouteEthernet(t *testing.T) {
	sel, err := SelectFrom(sampleAdapters(), 9)
	if err != nil {
		t.Fatalf("SelectFrom: %v", err)
	}

	if sel.Addr.String() != "192.168.1.4" {
		t.Errorf("addr = %s, want 192.168.1.4", sel.Addr)
	}
	if sel.IfIndex != 9 {
		t.Errorf("ifIndex = %d, want 9", sel.IfIndex)
	}
	if len(sel.Reasons) == 0 {
		t.Fatal("selection should explain itself")
	}
	if !strings.Contains(strings.Join(sel.Reasons, ","), "default route") {
		t.Errorf("reasons = %v, want the default route mentioned", sel.Reasons)
	}
}

func TestSelectFromRejectsVirtualAdapters(t *testing.T) {
	// With no default-route index, the virtual adapters must still lose.
	sel, err := SelectFrom(sampleAdapters(), 0)
	if err != nil {
		t.Fatalf("SelectFrom: %v", err)
	}
	if sel.Addr.String() != "192.168.1.4" {
		t.Errorf("addr = %s, want Ethernet to win on its gateway and type", sel.Addr)
	}
}

func TestSelectFromRejectsUnusableAdapters(t *testing.T) {
	adapters := []Adapter{
		{IfIndex: 1, Name: "Ethernet", IfType: ifTypeEthernet, Up: false, Addrs: []netip.Prefix{prefix("192.168.1.4/24")}},
		{IfIndex: 2, Name: "Down", IfType: ifTypeEthernet, Up: false, Addrs: []netip.Prefix{prefix("10.0.0.2/24")}},
		{IfIndex: 3, Name: "APIPA", IfType: ifTypeEthernet, Up: true, Addrs: []netip.Prefix{prefix("169.254.1.2/16")}},
		{IfIndex: 4, Name: "Public Only", IfType: ifTypeEthernet, Up: true, Addrs: []netip.Prefix{prefix("26.1.2.3/8")}},
		{IfIndex: 5, Name: "VMware Network Adapter VMnet9", IfType: ifTypeEthernet, Up: true, Addrs: []netip.Prefix{prefix("192.168.99.1/24")}},
		{IfIndex: 6, Name: "IPv6 Only", IfType: ifTypeEthernet, Up: true, Addrs: []netip.Prefix{prefix("fd00::1/64")}},
	}

	if _, err := SelectFrom(adapters, 1); err != ErrNoSuitableInterface {
		t.Fatalf("err = %v, want ErrNoSuitableInterface", err)
	}
}

func TestSelectFromBreaksTiesByMetric(t *testing.T) {
	adapters := []Adapter{
		{IfIndex: 10, Name: "Ethernet 2", IfType: ifTypeEthernet, Up: true, Addrs: []netip.Prefix{prefix("10.0.0.2/24")}, Metric: 50},
		{IfIndex: 11, Name: "Ethernet 3", IfType: ifTypeEthernet, Up: true, Addrs: []netip.Prefix{prefix("10.0.1.2/24")}, Metric: 10},
	}

	sel, err := SelectFrom(adapters, 0)
	if err != nil {
		t.Fatalf("SelectFrom: %v", err)
	}
	if sel.IfIndex != 11 {
		t.Errorf("ifIndex = %d, want the lower-metric adapter 11", sel.IfIndex)
	}
}

func TestSelectFromPrefersMostSpecificAddressOnAdapter(t *testing.T) {
	adapters := []Adapter{{
		IfIndex: 10, Name: "Ethernet", IfType: ifTypeEthernet, Up: true,
		Addrs:  []netip.Prefix{prefix("192.168.1.4/16"), prefix("192.168.1.4/24")},
		Metric: 1,
	}}

	sel, err := SelectFrom(adapters, 0)
	if err != nil {
		t.Fatalf("SelectFrom: %v", err)
	}
	if sel.Prefix.Bits() != 24 {
		t.Errorf("prefix = %s, want the /24", sel.Prefix)
	}
}
