//go:build windows

package netinfo

import (
	"fmt"
	"net"
	"os"
	"testing"
	"unsafe"
)

// TestRowStructSizes guards the hand-written MIB layouts. A padding mistake
// here silently misreads every PID.
func TestRowStructSizes(t *testing.T) {
	tests := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"MIB_UDPROW_OWNER_PID", unsafe.Sizeof(mibUDPRowOwnerPID{}), 12},
		{"MIB_TCPROW_OWNER_PID", unsafe.Sizeof(mibTCPRowOwnerPID{}), 24},
		{"MIB_UDP6ROW_OWNER_PID", unsafe.Sizeof(mibUDP6RowOwnerPID{}), 28},
		{"MIB_TCP6ROW_OWNER_PID", unsafe.Sizeof(mibTCP6RowOwnerPID{}), 56},
	}

	for _, tc := range tests {
		if tc.got != tc.want {
			t.Errorf("%s size = %d, want %d", tc.name, tc.got, tc.want)
		}
	}
}

func TestFindListenersFindsOurOwnSockets(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer pc.Close()

	port := pc.LocalAddr().(*net.UDPAddr).Port

	// The same port number can be held over TCP at the same time.
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("listen tcp on the same port: %v", err)
	}
	defer ln.Close()

	owners, err := FindListeners(port)
	if err != nil {
		t.Fatalf("FindListeners: %v", err)
	}

	pid := uint32(os.Getpid())
	var foundUDP, foundTCP bool
	for _, o := range owners {
		if o.PID != pid {
			continue
		}
		switch o.Protocol {
		case "udp4":
			foundUDP = true
		case "tcp4":
			foundTCP = true
		}
		if o.Image == "" {
			t.Errorf("%s owner %d has no image name", o.Protocol, pid)
		}
		if o.Port != uint16(port) {
			t.Errorf("reported port %d, want %d", o.Port, port)
		}
	}

	if !foundUDP {
		t.Errorf("UDP socket on %d not reported; owners: %v", port, owners)
	}
	if !foundTCP {
		t.Errorf("TCP listener on %d not reported; owners: %v", port, owners)
	}
}

func TestFindListenersRejectsBadPort(t *testing.T) {
	if _, err := FindListeners(0); err == nil {
		t.Fatal("port 0 should be rejected")
	}
	if _, err := FindListeners(70000); err == nil {
		t.Fatal("port 70000 should be rejected")
	}
}
