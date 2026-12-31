package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/BehlulBulca/dohbridge/internal/bootstrap"
	"github.com/BehlulBulca/dohbridge/internal/upstream"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// fakeExchanger stands in for the DoH provider.
type fakeExchanger struct {
	resp *dns.Msg
	err  error
}

func (f *fakeExchanger) Exchange(_ context.Context, _ *dns.Msg) (*dns.Msg, error) {
	if f.err != nil {
		return nil, f.err
	}
	// A real provider sees a zeroed ID because wireQuery clears it.
	out := f.resp.Copy()
	out.Id = 0
	return out, nil
}

func upstreamReply(name, ip string) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(name, dns.TypeA)
	m.Response = true
	if rr, err := dns.NewRR(name + " 60 IN A " + ip); err == nil {
		m.Answer = append(m.Answer, rr)
	}
	return m
}

func startSpike(t *testing.T, ex exchanger) string {
	t.Helper()

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = pc.Close()
	})

	ready := make(chan struct{})
	go func() {
		_ = serveSpikeConn(ctx, pc, ex, "fake", testLogger(), func() { close(ready) })
	}()

	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not become ready")
	}
	return pc.LocalAddr().String()
}

func TestServeSpikeRestoresIDAndQuestionCase(t *testing.T) {
	addr := startSpike(t, &fakeExchanger{resp: upstreamReply("example.com.", "192.0.2.10")})

	m := new(dns.Msg)
	m.SetQuestion("ExAmPlE.CoM.", dns.TypeA)
	m.Id = 0x4242

	c := &dns.Client{Net: "udp4", Timeout: 2 * time.Second}
	reply, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}

	if reply.Id != 0x4242 {
		t.Errorf("Id = %#x, want 0x4242 (client ID must be restored)", reply.Id)
	}
	if len(reply.Answer) != 1 {
		t.Fatalf("got %d answers, want 1", len(reply.Answer))
	}
	a, ok := reply.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("answer is %T, want *dns.A", reply.Answer[0])
	}
	if got := a.A.String(); got != "192.0.2.10" {
		t.Errorf("address = %s, want 192.0.2.10", got)
	}
	if reply.Question[0].Name != "ExAmPlE.CoM." {
		t.Errorf("question name = %q, want the client's original casing", reply.Question[0].Name)
	}
}

func TestServeSpikeReturnsServfailOnUpstreamError(t *testing.T) {
	addr := startSpike(t, &fakeExchanger{err: errors.New("upstream down")})

	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)

	c := &dns.Client{Net: "udp4", Timeout: 2 * time.Second}
	reply, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if reply.Rcode != dns.RcodeServerFailure {
		t.Errorf("rcode = %s, want SERVFAIL", dns.RcodeToString[reply.Rcode])
	}
}

func TestServeSpikeTruncatesForUDP(t *testing.T) {
	// Build a reply far larger than 512 bytes.
	big := new(dns.Msg)
	big.SetQuestion("example.com.", dns.TypeTXT)
	big.Response = true
	for i := 0; i < 20; i++ {
		rr, err := dns.NewRR("example.com. 60 IN TXT \"" + strings.Repeat("x", 50) + "\"")
		if err != nil {
			t.Fatalf("NewRR: %v", err)
		}
		big.Answer = append(big.Answer, rr)
	}

	addr := startSpike(t, &fakeExchanger{resp: big})

	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeTXT)
	m.RecursionDesired = true

	c := &dns.Client{Net: "udp4", Timeout: 2 * time.Second}
	reply, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if !reply.Truncated {
		t.Fatal("large reply without EDNS should be truncated for UDP")
	}
	if len(reply.Answer) >= 20 {
		t.Errorf("got all %d answers, want some dropped to fit 512 bytes", len(reply.Answer))
	}
	// Len() reports the uncompressed size, so measure what would actually go on
	// the wire.
	wire := reply.Copy()
	wire.Compress = true
	if n := wire.Len(); n > dns.MinMsgSize {
		t.Errorf("wire size = %d bytes, want <= %d", n, dns.MinMsgSize)
	}
}

// TestSpikeLiveDoH exercises the whole loop against a real provider. It is
// opt-in because it needs the network.
func TestSpikeLiveDoH(t *testing.T) {
	if os.Getenv("DOHBRIDGE_LIVE") == "" {
		t.Skip("set DOHBRIDGE_LIVE=1 to run against a real DoH provider")
	}

	bp, ok := bootstrap.ByName("cloudflare")
	if !ok {
		t.Fatal("cloudflare provider missing")
	}
	prov := upstream.NewProvider(bp)
	defer prov.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := prov.EnsurePins(ctx); err != nil {
		t.Fatalf("EnsurePins: %v", err)
	}

	addr := startSpike(t, prov)

	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)

	c := &dns.Client{Net: "udp4", Timeout: 5 * time.Second}
	reply, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if reply.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[reply.Rcode])
	}
	if len(reply.Answer) == 0 {
		t.Fatal("no answers from the live provider")
	}
}
