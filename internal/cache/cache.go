package cache

import (
	"container/list"
	"math"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// maxEntrySize refuses oversized responses so one large RRset cannot evict the
// whole cache.
const maxEntrySize = 8 << 10

// Cache is a bounded, TTL-aware response cache.
//
// Entries store data only: OPT records are stripped before storing and rebuilt
// for each client, because EDNS is session state, not answer content.
type Cache struct {
	mu sync.Mutex

	maxEntries int
	maxBytes   int
	maxTTL     uint32 // 0 means no ceiling

	bytes int
	ll    *list.List
	items map[Key]*list.Element
}

type entry struct {
	key    Key
	msg    *dns.Msg
	stored time.Time
	ttl    uint32
	size   int
}

// New returns a cache bounded by entry count and approximate wire size.
func New(maxEntries, maxBytes int, maxTTL uint32) *Cache {
	if maxEntries < 1 {
		maxEntries = 1
	}
	if maxBytes < 1 {
		maxBytes = 1
	}
	return &Cache{
		maxEntries: maxEntries,
		maxBytes:   maxBytes,
		maxTTL:     maxTTL,
		ll:         list.New(),
		items:      make(map[Key]*list.Element),
	}
}

// Get returns an independent copy of the cached response with every TTL
// decremented by the time elapsed since it was stored.
func (c *Cache) Get(k Key, now time.Time) (*dns.Msg, bool) {
	c.mu.Lock()
	el, ok := c.items[k]
	if !ok {
		c.mu.Unlock()
		return nil, false
	}

	e := el.Value.(*entry)
	elapsed := now.Sub(e.stored)
	if elapsed < 0 {
		elapsed = 0
	}
	if e.ttl == 0 || elapsed >= time.Duration(e.ttl)*time.Second {
		c.removeLocked(el)
		c.mu.Unlock()
		return nil, false
	}

	out := e.msg.Copy()
	c.ll.MoveToFront(el)
	c.mu.Unlock()

	// Decrement on the copy, never on the shared entry.
	dec := uint32(elapsed / time.Second)
	for _, section := range [][]dns.RR{out.Answer, out.Ns, out.Extra} {
		for _, rr := range section {
			h := rr.Header()
			if h.Ttl > dec {
				h.Ttl -= dec
			} else {
				h.Ttl = 0
			}
		}
	}
	return out, true
}

// Put stores a response if it is cacheable.
func (c *Cache) Put(k Key, m *dns.Msg, now time.Time) {
	if m == nil {
		return
	}

	ttl, ok := cacheTTL(m, c.maxTTL)
	if !ok {
		return
	}

	stored := m.Copy()
	stripOPT(stored)
	if isNegative(stored) {
		// RFC 2308: a cached negative response carries the negative TTL in its
		// SOA, not the SOA's original TTL.
		if soa := findSOA(stored.Ns); soa != nil {
			soa.Hdr.Ttl = ttl
		}
	}

	packed, err := stored.Pack()
	if err != nil {
		return
	}
	size := len(packed)
	if size > maxEntrySize {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if el, ok := c.items[k]; ok {
		c.removeLocked(el)
	}
	for c.ll.Len() >= c.maxEntries || (c.bytes+size > c.maxBytes && c.ll.Len() > 0) {
		oldest := c.ll.Back()
		if oldest == nil {
			break
		}
		c.removeLocked(oldest)
	}

	c.items[k] = c.ll.PushFront(&entry{
		key:    k,
		msg:    stored,
		stored: now,
		ttl:    ttl,
		size:   size,
	})
	c.bytes += size
}

// Len reports the number of stored entries.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}

func (c *Cache) removeLocked(el *list.Element) {
	e := el.Value.(*entry)
	delete(c.items, e.key)
	c.bytes -= e.size
	c.ll.Remove(el)
}

// cacheTTL applies the cacheability rules and returns the entry's lifetime.
func cacheTTL(m *dns.Msg, maxTTL uint32) (uint32, bool) {
	if m.Truncated {
		return 0, false
	}

	switch m.Rcode {
	case dns.RcodeSuccess:
		if len(m.Answer) > 0 {
			ttl := minTTL(m.Answer)
			if ttl == 0 {
				return 0, false
			}
			return clampTTL(ttl, maxTTL), true
		}
		// NODATA: a NOERROR with no answers is negative and needs an SOA.
		return negativeTTL(m, maxTTL)

	case dns.RcodeNameError:
		return negativeTTL(m, maxTTL)

	default:
		return 0, false
	}
}

// negativeTTL implements RFC 2308: min(SOA TTL, SOA MINIMUM).
func negativeTTL(m *dns.Msg, maxTTL uint32) (uint32, bool) {
	soa := findSOA(m.Ns)
	if soa == nil {
		return 0, false
	}
	ttl := soa.Hdr.Ttl
	if soa.Minttl < ttl {
		ttl = soa.Minttl
	}
	if ttl == 0 {
		return 0, false
	}
	return clampTTL(ttl, maxTTL), true
}

func minTTL(rrs []dns.RR) uint32 {
	min := uint32(math.MaxUint32)
	for _, rr := range rrs {
		if t := rr.Header().Ttl; t < min {
			min = t
		}
	}
	if min == math.MaxUint32 {
		return 0
	}
	return min
}

// clampTTL caps a TTL but never raises it: raising small TTLs would serve stale
// data longer than the authority intended.
func clampTTL(ttl, max uint32) uint32 {
	if max > 0 && ttl > max {
		return max
	}
	return ttl
}

func isNegative(m *dns.Msg) bool {
	if m.Rcode == dns.RcodeNameError {
		return true
	}
	return m.Rcode == dns.RcodeSuccess && len(m.Answer) == 0
}

func findSOA(rrs []dns.RR) *dns.SOA {
	for _, rr := range rrs {
		if soa, ok := rr.(*dns.SOA); ok {
			return soa
		}
	}
	return nil
}

func stripOPT(m *dns.Msg) {
	if len(m.Extra) == 0 {
		return
	}
	out := m.Extra[:0]
	for _, rr := range m.Extra {
		if rr.Header().Rrtype == dns.TypeOPT {
			continue
		}
		out = append(out, rr)
	}
	m.Extra = out
}
