package listener

import (
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestAllowed(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"192.168.1.4", true},
		{"10.1.2.3", true},
		{"172.16.0.9", true},
		{"172.31.255.254", true},
		{"127.0.0.1", true},
		{"169.254.10.1", true},
		{"::1", true},
		{"fd00::1", true},
		{"fe80::1", true},
		// IPv4-mapped IPv6 must be judged as the IPv4 address it encodes.
		{"::ffff:192.168.1.4", true},
		{"::ffff:8.8.8.8", false},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"172.32.0.1", false}, // outside 172.16/12
		{"100.64.0.1", false}, // CGNAT is opt-in, not default
		{"26.0.0.1", false},   // Radmin VPN range, public address space
	}
	for _, tc := range tests {
		if got := Allowed(netip.MustParseAddr(tc.addr)); got != tc.want {
			t.Errorf("Allowed(%s) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestAllowedRejectsInvalid(t *testing.T) {
	if Allowed(netip.Addr{}) {
		t.Fatal("zero address must not be allowed")
	}
}

func TestLimiterBurstThenRefill(t *testing.T) {
	l := NewLimiter(1, 2, 16)
	addr := netip.MustParseAddr("192.168.1.4")
	now := time.Unix(0, 0)

	if !l.Allow(addr, now) || !l.Allow(addr, now) {
		t.Fatal("first two queries should fit in the burst")
	}
	if l.Allow(addr, now) {
		t.Fatal("third query at the same instant must be refused")
	}
	if !l.Allow(addr, now.Add(time.Second)) {
		t.Fatal("a token should have refilled after one second")
	}
}

func TestLimiterSeparateClients(t *testing.T) {
	l := NewLimiter(0.001, 1, 16)
	now := time.Unix(0, 0)
	a := netip.MustParseAddr("192.168.1.4")
	b := netip.MustParseAddr("192.168.1.5")

	if !l.Allow(a, now) {
		t.Fatal("client A should get its token")
	}
	if !l.Allow(b, now) {
		t.Fatal("client B must not be affected by client A")
	}
	if l.Allow(a, now) {
		t.Fatal("client A should be exhausted")
	}
}

func TestAcceptMsgIgnoresResponses(t *testing.T) {
	var h dns.Header
	h.Bits = qrBit
	if got := acceptMsg(h); got != dns.MsgIgnore {
		t.Fatalf("QR set: got %v, want MsgIgnore", got)
	}

	h = dns.Header{Qdcount: 1}
	if got := acceptMsg(h); got != dns.MsgAccept {
		t.Fatalf("query: got %v, want MsgAccept", got)
	}
}

func TestAcceptMsgRejectsBadQueries(t *testing.T) {
	tests := []struct {
		name string
		hdr  dns.Header
		want dns.MsgAcceptAction
	}{
		{"no question", dns.Header{Qdcount: 0}, dns.MsgReject},
		{"two questions", dns.Header{Qdcount: 2}, dns.MsgReject},
		{"truncated", dns.Header{Qdcount: 1, Bits: tcBit}, dns.MsgReject},
		{"pseudo answer", dns.Header{Qdcount: 1, Ancount: 1}, dns.MsgReject},
		{"notify", dns.Header{Qdcount: 1, Bits: dns.OpcodeNotify << 11}, dns.MsgRejectNotImplemented},
		{"update", dns.Header{Qdcount: 1, Bits: dns.OpcodeUpdate << 11}, dns.MsgRejectNotImplemented},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := acceptMsg(tc.hdr); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
