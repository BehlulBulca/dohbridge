package listener

import (
	"math"
	"net/netip"
	"sync"
	"time"
)

// idleTTL is how long a client's bucket survives without a query.
const idleTTL = 10 * time.Minute

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter is a per-client token bucket.
//
// The map is bounded so a flood of spoofed sources cannot exhaust memory; when
// the bound is reached, idle buckets are swept and the query is refused rather
// than allocating unboundedly.
type Limiter struct {
	mu         sync.Mutex
	rate       float64
	burst      float64
	maxClients int
	buckets    map[netip.Addr]*bucket
}

// NewLimiter returns a limiter allowing rate queries per second with the given
// burst per client.
func NewLimiter(rate, burst float64, maxClients int) *Limiter {
	return &Limiter{
		rate:       rate,
		burst:      burst,
		maxClients: maxClients,
		buckets:    make(map[netip.Addr]*bucket),
	}
}

// Allow consumes one token for addr, refilling at the configured rate.
func (l *Limiter) Allow(addr netip.Addr, now time.Time) bool {
	addr = addr.Unmap().WithZone("")

	l.mu.Lock()
	defer l.mu.Unlock()

	b := l.buckets[addr]
	if b == nil {
		if len(l.buckets) >= l.maxClients {
			l.sweepLocked(now)
			if len(l.buckets) >= l.maxClients {
				return false
			}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[addr] = b
	}

	b.tokens = math.Min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now

	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (l *Limiter) sweepLocked(now time.Time) {
	for addr, b := range l.buckets {
		if now.Sub(b.last) > idleTTL {
			delete(l.buckets, addr)
		}
	}
}
