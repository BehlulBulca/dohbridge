package upstream

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/BehlulBulca/dohbridge/internal/bootstrap"
)

func TestProviderPlainDNSExchange(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	ready := make(chan struct{})
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			if rr, err := dns.NewRR("example.com. 60 IN A 192.0.2.99"); err == nil {
				m.Answer = append(m.Answer, rr)
			}
			_ = w.WriteMsg(m)
		}),
		NotifyStartedFunc: func() { close(ready) },
	}
	go func() { _ = srv.ActivateAndServe() }()
	defer srv.Shutdown()

	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("test DNS server did not start")
	}

	p := NewProvider(bootstrap.Provider{
		Name:    "local",
		Kind:    bootstrap.KindPlainDNS,
		Address: pc.LocalAddr().String(),
	})
	defer p.Close()

	if !p.IsPlain() {
		t.Fatal("provider should report itself as plain DNS")
	}
	if p.Target() != pc.LocalAddr().String() {
		t.Errorf("Target() = %q, want the server address", p.Target())
	}

	// Plain providers have no bootstrap problem, so this must be a no-op.
	if err := p.EnsurePins(context.Background()); err != nil {
		t.Fatalf("EnsurePins: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resp, err := p.Exchange(ctx, query(t))
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("got %d answers, want 1", len(resp.Answer))
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("answer is %T, want *dns.A", resp.Answer[0])
	}
	if got := a.A.String(); got != "192.0.2.99" {
		t.Errorf("address = %s, want 192.0.2.99", got)
	}
}

func TestProviderPlainDNSUnreachable(t *testing.T) {
	// Port 1 on loopback is not listening; the exchange must fail quickly and
	// surface an error rather than hanging.
	p := NewProvider(bootstrap.Provider{
		Name:    "dead",
		Kind:    bootstrap.KindPlainDNS,
		Address: "127.0.0.1:1",
	})
	defer p.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if _, err := p.Exchange(ctx, query(t)); err == nil {
		t.Fatal("expected an error from an unreachable server")
	}
}
