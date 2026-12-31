package listener

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/BehlulBulca/dohbridge/internal/netinfo"
)

func TestServerServesUDPAndTCPOnOnePort(t *testing.T) {
	ex := &fakeExchanger{resp: replyA(t, "example.com.", 60)}
	h := NewHandler(HandlerConfig{Pool: ex, Logger: discardLogger()})

	srv := NewServer("127.0.0.1:0", h, false, discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ctx) }()

	select {
	case <-srv.Ready():
	case err := <-errCh:
		t.Fatalf("server failed before ready: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("server did not become ready")
	}

	if srv.UDPAddr() == "" {
		t.Fatal("UDP listener is missing")
	}
	if srv.UDPAddr() != srv.TCPAddr() {
		t.Errorf("UDP %s and TCP %s should share one port", srv.UDPAddr(), srv.TCPAddr())
	}

	for _, network := range []string{"udp4", "tcp4"} {
		t.Run(network, func(t *testing.T) {
			addr := srv.UDPAddr()
			if network == "tcp4" {
				addr = srv.TCPAddr()
			}

			c := &dns.Client{Net: network, Timeout: 2 * time.Second}
			resp, _, err := c.Exchange(dnsQuery("example.com.", dns.TypeA), addr)
			if err != nil {
				t.Fatalf("exchange: %v", err)
			}
			if resp.Rcode != dns.RcodeSuccess {
				t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
			}
			if len(resp.Answer) != 1 {
				t.Fatalf("got %d answers, want 1", len(resp.Answer))
			}
		})
	}
}

func TestServerRejectsMalformedMessages(t *testing.T) {
	h := NewHandler(HandlerConfig{
		Pool:   &fakeExchanger{resp: replyA(t, "example.com.", 60)},
		Logger: discardLogger(),
	})
	srv := NewServer("127.0.0.1:0", h, false, discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ctx) }()

	select {
	case <-srv.Ready():
	case err := <-errCh:
		t.Fatalf("server failed before ready: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("server did not become ready")
	}

	// Zero questions must be rejected with FORMERR rather than reaching the
	// handler.
	m := new(dns.Msg)
	m.Id = 99
	m.RecursionDesired = true

	c := &dns.Client{Net: "udp4", Timeout: 2 * time.Second}
	resp, _, err := c.Exchange(m, srv.UDPAddr())
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if resp.Rcode != dns.RcodeFormatError {
		t.Errorf("rcode = %s, want FORMERR", dns.RcodeToString[resp.Rcode])
	}
}

func TestServerAllowPartialServesTCPOnly(t *testing.T) {
	// Occupy only the UDP half of a port.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer pc.Close()

	srv := NewServer(pc.LocalAddr().String(), NewHandler(HandlerConfig{
		Pool:   &fakeExchanger{resp: replyA(t, "example.com.", 60)},
		Logger: discardLogger(),
	}), true, discardLogger())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ctx) }()

	select {
	case <-srv.Ready():
	case err := <-errCh:
		t.Fatalf("server failed before ready: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("server did not become ready")
	}

	if srv.UDPAddr() != "" {
		t.Errorf("UDP should have been skipped, got %s", srv.UDPAddr())
	}
	if srv.TCPAddr() == "" {
		t.Fatal("TCP should still be serving")
	}

	c := &dns.Client{Net: "tcp4", Timeout: 2 * time.Second}
	resp, _, err := c.Exchange(dnsQuery("example.com.", dns.TypeA), srv.TCPAddr())
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
}

func TestServerReportsPortInUse(t *testing.T) {
	// Occupy a UDP port, then ask the server to bind it.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer pc.Close()

	srv := NewServer(pc.LocalAddr().String(), NewHandler(HandlerConfig{
		Pool:   &fakeExchanger{resp: replyA(t, "example.com.", 60)},
		Logger: discardLogger(),
	}), false, discardLogger())

	err = srv.Serve(context.Background())
	var inUse *PortInUseError
	if !errors.As(err, &inUse) {
		t.Fatalf("err = %v, want *PortInUseError", err)
	}
	if inUse.Port == 0 {
		t.Error("PortInUseError should carry the port")
	}
}

func TestPortInUseErrorNamesTheOwner(t *testing.T) {
	err := &PortInUseError{
		Port: 53,
		Owners: []netinfo.Owner{{
			Protocol: "udp",
			Addr:     netip.MustParseAddr("0.0.0.0"),
			Port:     53,
			PID:      4428,
			Image:    "svchost.exe",
			Service:  "Internet Connection Sharing",
		}},
	}

	msg := err.Error()
	for _, want := range []string{"53", "svchost.exe", "Internet Connection Sharing", "another port"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q does not mention %q", msg, want)
		}
	}
}
