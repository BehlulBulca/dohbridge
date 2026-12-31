//go:build windows

package netinfo

import (
	"errors"
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// platformSelect enumerates adapters, finds the one Windows routes internet
// traffic through, and scores the candidates.
func platformSelect() (Selection, error) {
	adapters, err := enumerate()
	if err != nil {
		return Selection{}, err
	}

	defaultIndex, err := defaultInterfaceIndex()
	if err != nil {
		return Selection{}, err
	}

	return SelectFrom(adapters, int(defaultIndex))
}

func enumerate() ([]Adapter, error) {
	flags := uint32(windows.GAA_FLAG_INCLUDE_GATEWAYS)

	var size uint32
	err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, nil, &size)
	if err != nil && !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) && !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
		return nil, fmt.Errorf("GetAdaptersAddresses(size): %w", err)
	}
	if size == 0 {
		return nil, errors.New("GetAdaptersAddresses returned no adapters")
	}

	buf := make([]byte, size)
	first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))

	if err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, first, &size); err != nil {
		return nil, fmt.Errorf("GetAdaptersAddresses: %w", err)
	}

	var adapters []Adapter
	for aa := first; aa != nil; aa = aa.Next {
		a := Adapter{
			IfIndex:     int(aa.IfIndex),
			Name:        windows.UTF16PtrToString(aa.FriendlyName),
			Description: windows.UTF16PtrToString(aa.Description),
			IfType:      int(aa.IfType),
			Up:          aa.OperStatus == windows.IfOperStatusUp,
			HasGateway:  aa.FirstGatewayAddress != nil,
			Metric:      int(aa.Ipv4Metric),
		}

		for ua := aa.FirstUnicastAddress; ua != nil; ua = ua.Next {
			ip := ua.Address.IP()
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			a.Addrs = append(a.Addrs, netip.PrefixFrom(addr.Unmap(), int(ua.OnLinkPrefixLength)))
		}

		adapters = append(adapters, a)
	}

	return adapters, nil
}

// defaultInterfaceIndex asks Windows which interface it would use to reach a
// public address. That single question ignores VPNs, hypervisor switches, and
// anything else that merely looks like a LAN.
func defaultInterfaceIndex() (uint32, error) {
	sa := &windows.SockaddrInet4{Addr: [4]byte{1, 1, 1, 1}}

	var index uint32
	if err := windows.GetBestInterfaceEx(sa, &index); err != nil {
		return 0, fmt.Errorf("GetBestInterfaceEx: %w", err)
	}
	if index == 0 {
		return 0, errors.New("GetBestInterfaceEx returned no interface")
	}
	return index, nil
}
