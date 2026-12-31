package listener

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/BehlulBulca/dohbridge/internal/cache"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// fakeExchanger stands in for the upstream pool.
type fakeExchanger struct {
	mu    sync.Mutex
	calls int
	resp  *dns.Msg
	err   error
	delay time.Duration
}

func (f *fakeExchanger) Exchange(ctx context.Context, _ *dns.Msg) (*dns.Msg, error) {
	f.mu.Lock()
	f.calls++
	resp, err, delay := f.resp, f.err, f.delay
	f.mu.Unlock()

	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err != nil {
		return nil, err
	}
	return resp.Copy(), nil
}

func (f *fakeExchanger) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// recorder is a dns.ResponseWriter that captures the reply.
type recorder struct {
	local, remote net.Addr
	msg           *dns.Msg
	writes        int
}

func newRecorder(remoteIP string) *recorder {
	return &recorder{
		local:  &net.UDPAddr{IP: net.ParseIP("192.168.1.4"), Port: 53},
		remote: &net.UDPAddr{IP: net.ParseIP(remoteIP), Port: 5353},
	}
}

func (r *recorder) LocalAddr() net.Addr         { return r.local }
func (r *recorder) RemoteAddr() net.Addr        { return r.remote }
func (r *recorder) WriteMsg(m *dns.Msg) error   { r.writes++; r.msg = m.Copy(); return nil }
func (r *recorder) Write(b []byte) (int, error) { return len(b), nil }
func (r *recorder) Close() error                { return nil }
func (r *recorder) TsigStatus() error           { return nil }
func (r *recorder) TsigTimersOnly(bool)         {}
func (r *recorder) Hijack()                     {}

func replyA(t *testing.T, name string, ttl uint32) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(name, dns.TypeA)
	m.Response = true
	rr, err := dns.NewRR(fmt.Sprintf("%s %d IN A 192.0.2.1", name, ttl))
	if err != nil {
		t.Fatalf("NewRR: %v", err)
	}
	m.Answer = append(m.Answer, rr)
	return m
}

func dnsQuery(name string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	return m
}

func TestHandlerDropsNonPrivateSources(t *testing.T) {
	ex := &fakeExchanger{resp: replyA(t, "example.com.", 60)}
	h := NewHandler(HandlerConfig{Pool: ex, Logger: discardLogger()})

	rec := newRecorder("8.8.8.8")
	h.ServeDNS(rec, dnsQuery("example.com.", dns.TypeA))

	if rec.writes != 0 {
		t.Fatalf("wrote %d replies to a public source, want 0", rec.writes)
	}
	if ex.Calls() != 0 {
		t.Fatal("query from a public source reached upstream")
	}
}

func TestHandlerRefusesOverRateLimit(t *testing.T) {
	ex := &fakeExchanger{resp: replyA(t, "example.com.", 60)}
	h := NewHandler(HandlerConfig{
		Pool:    ex,
		Limiter: NewLimiter(0.001, 1, 16),
		Logger:  discardLogger(),
	})

	first := newRecorder("192.168.1.50")
	h.ServeDNS(first, dnsQuery("example.com.", dns.TypeA))
	if first.msg == nil || first.msg.Rcode != dns.RcodeSuccess {
		t.Fatalf("first query should succeed, got %v", first.msg)
	}

	second := newRecorder("192.168.1.50")
	h.ServeDNS(second, dnsQuery("example.com.", dns.TypeA))
	if second.msg == nil || second.msg.Rcode != dns.RcodeRefused {
		t.Fatalf("second query should be REFUSED, got %v", second.msg)
	}
}

func TestHandlerRefusesANYAndZoneTransfers(t *testing.T) {
	for _, qtype := range []uint16{dns.TypeANY, dns.TypeAXFR, dns.TypeIXFR} {
		t.Run(dns.TypeToString[qtype], func(t *testing.T) {
			ex := &fakeExchanger{resp: replyA(t, "example.com.", 60)}
			h := NewHandler(HandlerConfig{Pool: ex, Logger: discardLogger()})

			rec := newRecorder("192.168.1.50")
			h.ServeDNS(rec, dnsQuery("example.com.", qtype))

			if rec.msg == nil || rec.msg.Rcode != dns.RcodeRefused {
				t.Fatalf("rcode = %v, want REFUSED", rec.msg)
			}
			if ex.Calls() != 0 {
				t.Fatal("refused query reached upstream")
			}
		})
	}
}

func TestHandlerCachesRepeatedQueries(t *testing.T) {
	ex := &fakeExchanger{resp: replyA(t, "example.com.", 60)}
	h := NewHandler(HandlerConfig{
		Pool:   ex,
		Cache:  cache.New(100, 1<<20, 0),
		Logger: discardLogger(),
	})

	for i := 0; i < 3; i++ {
		rec := newRecorder("192.168.1.50")
		h.ServeDNS(rec, dnsQuery("example.com.", dns.TypeA))
		if rec.msg == nil || rec.msg.Rcode != dns.RcodeSuccess {
			t.Fatalf("query %d failed: %v", i+1, rec.msg)
		}
	}

	if got := ex.Calls(); got != 1 {
		t.Errorf("upstream calls = %d, want 1 (cache should serve repeats)", got)
	}
}

func TestHandlerReturnsServfailOnUpstreamError(t *testing.T) {
	h := NewHandler(HandlerConfig{
		Pool:   &fakeExchanger{err: errors.New("boom")},
		Logger: discardLogger(),
	})

	rec := newRecorder("192.168.1.50")
	h.ServeDNS(rec, dnsQuery("example.com.", dns.TypeA))

	if rec.msg == nil || rec.msg.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode = %v, want SERVFAIL", rec.msg)
	}
}

func TestHandlerCoalescesConcurrentMisses(t *testing.T) {
	ex := &fakeExchanger{
		resp:  replyA(t, "example.com.", 60),
		delay: 100 * time.Millisecond,
	}
	h := NewHandler(HandlerConfig{
		Pool:   ex,
		Cache:  cache.New(100, 1<<20, 0),
		Logger: discardLogger(),
	})

	const clients = 8
	var wg sync.WaitGroup
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := newRecorder("192.168.1.50")
			h.ServeDNS(rec, dnsQuery("example.com.", dns.TypeA))
		}()
	}
	wg.Wait()

	if got := ex.Calls(); got != 1 {
		t.Errorf("upstream calls = %d, want 1 for identical concurrent queries", got)
	}
}

func TestShapeRestoresIDAndQuestionCase(t *testing.T) {
	req := dnsQuery("ExAmPlE.CoM.", dns.TypeA)
	req.Id = 0x4242

	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Id = 0
	resp.Question[0].Name = "example.com."

	Shape(resp, req, true)

	if resp.Id != 0x4242 {
		t.Errorf("Id = %#x, want 0x4242", resp.Id)
	}
	if resp.Question[0].Name != "ExAmPlE.CoM." {
		t.Errorf("question = %q, want the client's casing", resp.Question[0].Name)
	}
}

func TestShapeTreatsEDNSAsSessionState(t *testing.T) {
	req := dnsQuery("example.com.", dns.TypeA)
	req.SetEdns0(4096, true)

	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.SetEdns0(512, false) // upstream's own OPT must be replaced

	Shape(resp, req, true)

	opt := resp.IsEdns0()
	if opt == nil {
		t.Fatal("client's EDNS was not rebuilt")
	}
	if opt.UDPSize() != 4096 {
		t.Errorf("advertised size = %d, want 4096", opt.UDPSize())
	}
	if !opt.Do() {
		t.Error("DO bit was not propagated")
	}

	plain := dnsQuery("example.com.", dns.TypeA)
	resp2 := new(dns.Msg)
	resp2.SetReply(plain)
	resp2.SetEdns0(4096, false)
	Shape(resp2, plain, true)
	if resp2.IsEdns0() != nil {
		t.Error("a non-EDNS client must not receive an OPT")
	}
}

func TestShapeTruncatesOnlyForUDP(t *testing.T) {
	big := new(dns.Msg)
	big.SetQuestion("example.com.", dns.TypeTXT)
	big.Response = true
	for i := 0; i < 40; i++ {
		rr, err := dns.NewRR(`example.com. 60 IN TXT "` + strings.Repeat("x", 40) + `"`)
		if err != nil {
			t.Fatalf("NewRR: %v", err)
		}
		big.Answer = append(big.Answer, rr)
	}

	req := dnsQuery("example.com.", dns.TypeTXT)

	udp := big.Copy()
	Shape(udp, req, true)
	if !udp.Truncated {
		t.Error("large UDP response should be truncated")
	}

	tcp := big.Copy()
	Shape(tcp, req, false)
	if tcp.Truncated {
		t.Error("TCP response must not be truncated")
	}
	if len(tcp.Answer) != len(big.Answer) {
		t.Error("TCP response dropped records")
	}
}
