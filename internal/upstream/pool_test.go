package upstream

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/BehlulBulca/dohbridge/internal/bootstrap"
	"github.com/BehlulBulca/dohbridge/internal/testdoh"
)

func providerFor(s *testdoh.Server) *Provider {
	return NewProvider(bootstrap.Provider{
		Name: fmt.Sprintf("test-%d", s.Port),
		Host: s.Host,
		URL:  s.URL(),
		Pins: []netip.Addr{s.Addr()},
	}, WithRootCAs(s.CA))
}

func newTestPool(t *testing.T, servers ...*testdoh.Server) *Pool {
	t.Helper()

	providers := make([]*Provider, 0, len(servers))
	for _, s := range servers {
		providers = append(providers, providerFor(s))
	}
	pool := NewPool(providers, 2)
	// Keep the tests fast; production uses 2s per attempt and 4s total.
	pool.attempt = 300 * time.Millisecond
	pool.budget = 1 * time.Second

	t.Cleanup(func() { _ = pool.Close() })
	return pool
}

func testQuery(t *testing.T) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	return m
}

func TestPoolFailsOverToNextProvider(t *testing.T) {
	bad := testdoh.New(t)
	bad.SetMode(testdoh.ModeError500)
	good := testdoh.New(t)

	pool := newTestPool(t, bad, good)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resp, err := pool.Exchange(ctx, testQuery(t))
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("got %d answers, want 1", len(resp.Answer))
	}
	if bad.Hits() != 1 {
		t.Errorf("bad provider hits = %d, want 1", bad.Hits())
	}
	if good.Hits() != 1 {
		t.Errorf("good provider hits = %d, want 1", good.Hits())
	}
}

func TestPoolSkipsProviderAfterBreakerOpens(t *testing.T) {
	bad := testdoh.New(t)
	bad.SetMode(testdoh.ModeError500)
	good := testdoh.New(t)

	pool := newTestPool(t, bad, good)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for i := 0; i < breakerFailureThreshold; i++ {
		if _, err := pool.Exchange(ctx, testQuery(t)); err != nil {
			t.Fatalf("query %d: %v", i+1, err)
		}
	}
	if bad.Hits() != breakerFailureThreshold {
		t.Fatalf("bad provider hits = %d, want %d", bad.Hits(), breakerFailureThreshold)
	}

	// The breaker is now open, so the next query must not touch it.
	if _, err := pool.Exchange(ctx, testQuery(t)); err != nil {
		t.Fatalf("query after breaker opened: %v", err)
	}
	if bad.Hits() != breakerFailureThreshold {
		t.Errorf("bad provider was contacted while its breaker was open: hits = %d", bad.Hits())
	}
}

func TestPoolReportsFailureWhenAllProvidersFail(t *testing.T) {
	a := testdoh.New(t)
	a.SetMode(testdoh.ModeError500)
	b := testdoh.New(t)
	b.SetMode(testdoh.ModeError500)

	pool := newTestPool(t, a, b)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := pool.Exchange(ctx, testQuery(t)); err == nil {
		t.Fatal("expected an error when every provider fails")
	}
}

func TestPoolTimesOutHangingProviderAndFailsOver(t *testing.T) {
	hang := testdoh.New(t)
	hang.SetMode(testdoh.ModeHang)
	good := testdoh.New(t)

	pool := newTestPool(t, hang, good)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	resp, err := pool.Exchange(ctx, testQuery(t))
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("got %d answers, want 1", len(resp.Answer))
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("failover took %v; the per-attempt timeout should have cut it short", elapsed)
	}
}

func TestPoolRespectsTotalBudget(t *testing.T) {
	a := testdoh.New(t)
	a.SetMode(testdoh.ModeHang)
	b := testdoh.New(t)
	b.SetMode(testdoh.ModeHang)

	pool := newTestPool(t, a, b)
	pool.budget = 400 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	if _, err := pool.Exchange(ctx, testQuery(t)); err == nil {
		t.Fatal("expected an error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("Exchange took %v, want it bounded by the budget", elapsed)
	}
}

func TestPoolPrefersSelectedProvider(t *testing.T) {
	first := testdoh.New(t)
	second := testdoh.New(t)

	pool := newTestPool(t, first, second)
	pool.SetPreferred(fmt.Sprintf("test-%d", second.Port))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for i := 0; i < 3; i++ {
		if _, err := pool.Exchange(ctx, testQuery(t)); err != nil {
			t.Fatalf("query %d: %v", i+1, err)
		}
	}

	if second.Hits() != 3 {
		t.Errorf("preferred provider hits = %d, want 3", second.Hits())
	}
	if first.Hits() != 0 {
		t.Errorf("fallback provider hits = %d, want 0", first.Hits())
	}
	if got := pool.Preferred(); got != fmt.Sprintf("test-%d", second.Port) {
		t.Errorf("Preferred() = %q", got)
	}
}

func TestPoolFallsBackWhenPreferredFails(t *testing.T) {
	good := testdoh.New(t)
	bad := testdoh.New(t)
	bad.SetMode(testdoh.ModeError500)

	pool := newTestPool(t, good, bad)
	pool.SetPreferred(fmt.Sprintf("test-%d", bad.Port))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := pool.Exchange(ctx, testQuery(t)); err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if bad.Hits() != 1 {
		t.Errorf("preferred provider hits = %d, want 1", bad.Hits())
	}
	if good.Hits() != 1 {
		t.Errorf("fallback provider hits = %d, want 1", good.Hits())
	}
}

func TestPoolEmptyPreferenceRestoresConfiguredOrder(t *testing.T) {
	first := testdoh.New(t)
	second := testdoh.New(t)

	pool := newTestPool(t, first, second)
	pool.SetPreferred(fmt.Sprintf("test-%d", second.Port))
	pool.SetPreferred("")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := pool.Exchange(ctx, testQuery(t)); err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if first.Hits() != 1 {
		t.Errorf("first configured provider hits = %d, want 1", first.Hits())
	}
	if second.Hits() != 0 {
		t.Errorf("second provider hits = %d, want 0", second.Hits())
	}
	if got := pool.Preferred(); got != "" {
		t.Errorf("Preferred() = %q, want empty", got)
	}
}

func TestPoolReturnsErrAllOpenWhenEverythingIsCoolingDown(t *testing.T) {
	a := testdoh.New(t)
	a.SetMode(testdoh.ModeError500)
	b := testdoh.New(t)
	b.SetMode(testdoh.ModeError500)

	pool := newTestPool(t, a, b)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for i := 0; i < breakerFailureThreshold*2; i++ {
		_, _ = pool.Exchange(ctx, testQuery(t))
	}

	_, err := pool.Exchange(ctx, testQuery(t))
	if !errors.Is(err, ErrAllOpen) {
		t.Fatalf("err = %v, want ErrAllOpen", err)
	}
}
