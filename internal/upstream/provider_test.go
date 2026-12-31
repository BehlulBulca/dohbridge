package upstream

import (
	"context"
	"crypto/x509"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/BehlulBulca/dohbridge/internal/bootstrap"
	"github.com/BehlulBulca/dohbridge/internal/testdoh"
)

func newTestProvider(s *testdoh.Server, roots *x509.CertPool) *Provider {
	return NewProvider(bootstrap.Provider{
		Name: "test",
		Host: s.Host,
		URL:  s.URL(),
		Pins: []netip.Addr{s.Addr()},
	}, WithRootCAs(roots))
}

func query(t *testing.T) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	m.Id = 0x1234
	return m
}

func TestProviderExchangeUsesHTTP2AndPinnedDial(t *testing.T) {
	s := testdoh.New(t)
	p := newTestProvider(s, s.CA)
	defer p.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resp, err := p.Exchange(ctx, query(t))
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("got %d answers, want 1", len(resp.Answer))
	}

	req := s.LastRequest()
	if req.Method != "POST" {
		t.Errorf("method = %s, want POST", req.Method)
	}
	if req.ContentType != mediaType {
		t.Errorf("content type = %q, want %q", req.ContentType, mediaType)
	}
	// The mock host cannot resolve, so reaching it proves the pin was used.
	if req.ProtoMajor != 2 {
		t.Errorf("HTTP version = %d, want 2", req.ProtoMajor)
	}
	if req.ID != 0 {
		t.Errorf("wire ID = %#x, want 0 for RFC 8484 cacheability", req.ID)
	}
}

func TestProviderRestoresCallerID(t *testing.T) {
	s := testdoh.New(t)
	p := newTestProvider(s, s.CA)
	defer p.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	m := query(t)
	if m.Id != 0x1234 {
		t.Fatal("test setup error")
	}
	if _, err := p.Exchange(ctx, m); err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if m.Id != 0x1234 {
		t.Errorf("Exchange mutated the caller's message ID to %#x", m.Id)
	}
}

func TestProviderRejectsWrongServerName(t *testing.T) {
	s := testdoh.New(t)

	// The certificate covers doh.test, so a provider claiming wrong.test must
	// fail verification rather than fall back to an unverified connection.
	p := NewProvider(bootstrap.Provider{
		Name: "wrong",
		Host: "wrong.test",
		URL:  "https://wrong.test:" + strconv.Itoa(int(s.Port)) + "/dns-query",
		Pins: []netip.Addr{s.Addr()},
	}, WithRootCAs(s.CA))
	defer p.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := p.Exchange(ctx, query(t)); err == nil {
		t.Fatal("expected a TLS verification failure")
	}
}

func TestProviderErrorsOnBadModes(t *testing.T) {
	modes := []struct {
		name string
		mode testdoh.Mode
	}{
		{"500", testdoh.ModeError500},
		{"429", testdoh.ModeError429},
		{"malformed", testdoh.ModeMalformed},
		{"wrong content type", testdoh.ModeWrongContentType},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			s := testdoh.New(t)
			s.SetMode(tc.mode)
			p := newTestProvider(s, s.CA)
			defer p.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			if _, err := p.Exchange(ctx, query(t)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestProviderRespectsContextDeadline(t *testing.T) {
	s := testdoh.New(t)
	s.SetMode(testdoh.ModeHang)
	p := newTestProvider(s, s.CA)
	defer p.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	start := time.Now()
	if _, err := p.Exchange(ctx, query(t)); err == nil {
		t.Fatal("expected a timeout error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("Exchange took %v, expected it to honour the deadline", elapsed)
	}
}

func TestProviderWithoutPinsRefusesToDial(t *testing.T) {
	s := testdoh.New(t)
	p := NewProvider(bootstrap.Provider{
		Name: "nopin",
		Host: s.Host,
		URL:  s.URL(),
	}, WithRootCAs(s.CA))
	defer p.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// No system resolution per query: without pins this must fail outright.
	if _, err := p.Exchange(ctx, query(t)); err == nil {
		t.Fatal("expected a failure with no pinned addresses")
	}
	if hits := s.Hits(); hits != 0 {
		t.Errorf("server saw %d requests; none should have been sent", hits)
	}
}
