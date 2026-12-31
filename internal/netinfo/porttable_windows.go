//go:build windows

package netinfo

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"sort"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// iphlpapi.dll is called directly because golang.org/x/sys/windows does not
// wrap GetExtended{Udp,Tcp}Table.
var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedUDPTable = iphlpapi.NewProc("GetExtendedUdpTable")
	procGetExtendedTCPTable = iphlpapi.NewProc("GetExtendedTcpTable")
)

const (
	udpTableOwnerPID          = 1
	tcpTableOwnerPIDListener  = 3
	tcpTableOwnerPIDListener6 = 4

	errInsufficientBuffer = 122
)

// Row layouts from iprtrmib.h. Sizes matter: they are parsed out of a raw
// buffer whose header is a single DWORD count.
type mibUDPRowOwnerPID struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPID uint32
}

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

type mibUDP6RowOwnerPID struct {
	LocalAddr    [16]byte
	LocalScopeID uint32
	LocalPort    uint32
	OwningPID    uint32
}

type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	State         uint32
	OwningPID     uint32
}

// FindListeners reports every process holding port on UDP or TCP.
//
// Both transports are checked because they can be held by different processes:
// for example, Internet Connection Sharing can own UDP :53 while a local DNS
// proxy owns TCP :53.
func FindListeners(port int) ([]Owner, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("netinfo: invalid port %d", port)
	}
	p := uint16(port)

	var owners []Owner
	var errs []error

	collect := func(found []Owner, err error) {
		if err != nil {
			errs = append(errs, err)
			return
		}
		owners = append(owners, found...)
	}

	collect(udpOwners4(p))
	collect(udpOwners6(p))
	collect(tcpOwners4(p))
	collect(tcpOwners6(p))

	if len(owners) == 0 && len(errs) > 0 {
		return nil, errors.Join(errs...)
	}

	return finalizeOwners(owners), nil
}

func finalizeOwners(owners []Owner) []Owner {
	if len(owners) == 0 {
		return nil
	}

	services := serviceMap()

	seen := make(map[string]struct{}, len(owners))
	out := make([]Owner, 0, len(owners))

	for _, o := range owners {
		key := fmt.Sprintf("%s|%s|%d|%d", o.Protocol, o.Addr, o.Port, o.PID)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}

		o.Image = processImage(o.PID)
		o.Service = services[o.PID]
		out = append(out, o)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Protocol != out[j].Protocol {
			return out[i].Protocol < out[j].Protocol
		}
		return out[i].Addr.Less(out[j].Addr)
	})
	return out
}

func udpOwners4(port uint16) ([]Owner, error) {
	buf, n, err := readTable(procGetExtendedUDPTable, udpTableOwnerPID, windows.AF_INET, unsafe.Sizeof(mibUDPRowOwnerPID{}))
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}

	rows := unsafe.Slice((*mibUDPRowOwnerPID)(unsafe.Pointer(&buf[4])), n)
	out := make([]Owner, 0, n)
	for _, r := range rows {
		if windows.Ntohs(uint16(r.LocalPort)) != port {
			continue
		}
		out = append(out, Owner{Protocol: "udp4", Addr: ipv4FromDWORD(r.LocalAddr), Port: port, PID: r.OwningPID})
	}
	return out, nil
}

func udpOwners6(port uint16) ([]Owner, error) {
	buf, n, err := readTable(procGetExtendedUDPTable, udpTableOwnerPID, windows.AF_INET6, unsafe.Sizeof(mibUDP6RowOwnerPID{}))
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}

	rows := unsafe.Slice((*mibUDP6RowOwnerPID)(unsafe.Pointer(&buf[4])), n)
	out := make([]Owner, 0, n)
	for _, r := range rows {
		if windows.Ntohs(uint16(r.LocalPort)) != port {
			continue
		}
		out = append(out, Owner{Protocol: "udp6", Addr: netip.AddrFrom16(r.LocalAddr), Port: port, PID: r.OwningPID})
	}
	return out, nil
}

func tcpOwners4(port uint16) ([]Owner, error) {
	buf, n, err := readTable(procGetExtendedTCPTable, tcpTableOwnerPIDListener, windows.AF_INET, unsafe.Sizeof(mibTCPRowOwnerPID{}))
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}

	rows := unsafe.Slice((*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[4])), n)
	out := make([]Owner, 0, n)
	for _, r := range rows {
		if windows.Ntohs(uint16(r.LocalPort)) != port {
			continue
		}
		out = append(out, Owner{Protocol: "tcp4", Addr: ipv4FromDWORD(r.LocalAddr), Port: port, PID: r.OwningPID})
	}
	return out, nil
}

func tcpOwners6(port uint16) ([]Owner, error) {
	buf, n, err := readTable(procGetExtendedTCPTable, tcpTableOwnerPIDListener6, windows.AF_INET6, unsafe.Sizeof(mibTCP6RowOwnerPID{}))
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}

	rows := unsafe.Slice((*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf[4])), n)
	out := make([]Owner, 0, n)
	for _, r := range rows {
		if windows.Ntohs(uint16(r.LocalPort)) != port {
			continue
		}
		out = append(out, Owner{Protocol: "tcp6", Addr: netip.AddrFrom16(r.LocalAddr), Port: port, PID: r.OwningPID})
	}
	return out, nil
}

// readTable performs the two-call sizing pattern and returns the raw buffer
// plus the entry count from its header.
func readTable(proc *windows.LazyProc, class, family uint32, rowSize uintptr) ([]byte, int, error) {
	var size uint32
	r, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(class), 0)
	if r != 0 && r != errInsufficientBuffer {
		return nil, 0, fmt.Errorf("table sizing failed with Windows error %d", r)
	}
	if size == 0 {
		return nil, 0, nil
	}

	buf := make([]byte, size)
	r, _, _ = proc.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0, uintptr(family), uintptr(class), 0,
	)
	if r != 0 {
		return nil, 0, fmt.Errorf("table read failed with Windows error %d", r)
	}

	count := int(*(*uint32)(unsafe.Pointer(&buf[0])))
	if 4+uintptr(count)*rowSize > uintptr(len(buf)) {
		return nil, 0, errors.New("table buffer is shorter than its entry count")
	}
	return buf, count, nil
}

// ipv4FromDWORD converts an IPv4 address stored in network byte order.
// On little-endian Windows the field's memory is already in wire order.
func ipv4FromDWORD(v uint32) netip.Addr {
	b := *(*[4]byte)(unsafe.Pointer(&v))
	return netip.AddrFrom4(b)
}

func processImage(pid uint32) string {
	if pid == 0 {
		return ""
	}

	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err == nil {
		defer windows.CloseHandle(h)

		buf := make([]uint16, 4096)
		size := uint32(len(buf))
		if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err == nil {
			if path := syscall.UTF16ToString(buf[:size]); path != "" {
				return filepath.Base(path)
			}
		}
	}

	return imageFromToolhelp(pid)
}

func imageFromToolhelp(pid uint32) string {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))

	if err := windows.Process32First(snap, &entry); err != nil {
		return ""
	}
	for {
		if entry.ProcessID == pid {
			return syscall.UTF16ToString(entry.ExeFile[:])
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			return ""
		}
	}
}

// serviceMap maps a process ID to the Windows service running inside it, so a
// shared svchost can be reported as "SharedAccess (Internet Connection Sharing)".
func serviceMap() map[uint32]string {
	mgr, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return nil
	}
	defer windows.CloseServiceHandle(mgr)

	var needed, returned, resume uint32
	err = windows.EnumServicesStatusEx(mgr, windows.SC_ENUM_PROCESS_INFO, windows.SERVICE_WIN32,
		windows.SERVICE_STATE_ALL, nil, 0, &needed, &returned, &resume, nil)
	if err != nil && !errors.Is(err, windows.ERROR_MORE_DATA) && !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		return nil
	}
	if needed == 0 {
		return nil
	}

	buf := make([]byte, needed)
	resume = 0
	if err := windows.EnumServicesStatusEx(mgr, windows.SC_ENUM_PROCESS_INFO, windows.SERVICE_WIN32,
		windows.SERVICE_STATE_ALL, &buf[0], needed, &needed, &returned, &resume, nil); err != nil {
		return nil
	}

	out := make(map[uint32]string, returned)
	entries := unsafe.Slice((*windows.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Pointer(&buf[0])), returned)
	for _, e := range entries {
		pid := e.ServiceStatusProcess.ProcessId
		if pid == 0 {
			continue
		}
		name := windows.UTF16PtrToString(e.ServiceName)
		display := windows.UTF16PtrToString(e.DisplayName)
		if name == "" {
			continue
		}
		if display != "" {
			out[pid] = name + " (" + display + ")"
		} else {
			out[pid] = name
		}
	}
	return out
}
