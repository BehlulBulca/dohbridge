package cache

import (
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func keyA(t *testing.T, name string) Key {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(name, dns.TypeA)
	k, ok := KeyFor(m)
	if !ok {
		t.Fatalf("KeyFor(%s) not cacheable", name)
	}
	return k
}

func answerMsg(t *testing.T, name string, ttl uint32) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(name, dns.TypeA)
	m.Response = true
	rr, err := dns.NewRR(name + " " + strconv.FormatUint(uint64(ttl), 10) + " IN A 192.0.2.1")
	if err != nil {
		t.Fatalf("NewRR: %v", err)
	}
	m.Answer = append(m.Answer, rr)
	return m
}

func soaRR(t *testing.T, name string, ttl, minttl uint32) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(name + " " + strconv.FormatUint(uint64(ttl), 10) +
		" IN SOA ns.example.com. hostmaster.example.com. 1 3600 600 86400 " +
		strconv.FormatUint(uint64(minttl), 10))
	if err != nil {
		t.Fatalf("NewRR SOA: %v", err)
	}
	return rr
}

func TestPutGetDecrementsTTL(t *testing.T) {
	c := New(8, 1<<20, 0)
	now := time.Unix(0, 0)
	k := keyA(t, "example.com.")
	c.Put(k, answerMsg(t, "example.com.", 60), now)

	got, ok := c.Get(k, now.Add(10*time.Second))
	if !ok {
		t.Fatal("entry should still be present")
	}
	if ttl := got.Answer[0].Header().Ttl; ttl != 50 {
		t.Errorf("TTL = %d, want 50", ttl)
	}
}

func TestEntryExpires(t *testing.T) {
	c := New(8, 1<<20, 0)
	now := time.Unix(0, 0)
	k := keyA(t, "example.com.")
	c.Put(k, answerMsg(t, "example.com.", 30), now)

	if _, ok := c.Get(k, now.Add(31*time.Second)); ok {
		t.Fatal("entry should have expired")
	}
	if c.Len() != 0 {
		t.Errorf("expired entry was not removed: Len = %d", c.Len())
	}
}

func TestNegativeCachingUsesSOAMinimum(t *testing.T) {
	c := New(8, 1<<20, 0)
	now := time.Unix(0, 0)
	k := keyA(t, "missing.example.")

	m := new(dns.Msg)
	m.SetQuestion("missing.example.", dns.TypeA)
	m.Response = true
	m.Rcode = dns.RcodeNameError
	m.Ns = append(m.Ns, soaRR(t, "example.", 300, 60))
	c.Put(k, m, now)

	got, ok := c.Get(k, now.Add(10*time.Second))
	if !ok {
		t.Fatal("negative entry should be cached")
	}
	if got.Rcode != dns.RcodeNameError {
		t.Errorf("rcode = %d, want NXDOMAIN", got.Rcode)
	}
	if ttl := got.Ns[0].Header().Ttl; ttl != 50 {
		t.Errorf("SOA TTL = %d, want 50 (60 minimum minus 10 elapsed)", ttl)
	}

	if _, ok := c.Get(k, now.Add(61*time.Second)); ok {
		t.Fatal("negative entry should expire at the SOA minimum")
	}
}

func TestNODATAIsCached(t *testing.T) {
	c := New(8, 1<<20, 0)
	now := time.Unix(0, 0)
	k := keyA(t, "nodata.example.")

	m := new(dns.Msg)
	m.SetQuestion("nodata.example.", dns.TypeA)
	m.Response = true // NOERROR, no answers
	m.Ns = append(m.Ns, soaRR(t, "example.", 120, 60))
	c.Put(k, m, now)

	if _, ok := c.Get(k, now.Add(time.Second)); !ok {
		t.Fatal("NODATA with an SOA should be cached")
	}
}

func TestUncacheableResponses(t *testing.T) {
	now := time.Unix(0, 0)

	tests := []struct {
		name string
		msg  func(t *testing.T) *dns.Msg
	}{
		{"ttl zero", func(t *testing.T) *dns.Msg { return answerMsg(t, "example.com.", 0) }},
		{"truncated", func(t *testing.T) *dns.Msg {
			m := answerMsg(t, "example.com.", 60)
			m.Truncated = true
			return m
		}},
		{"servfail", func(t *testing.T) *dns.Msg {
			m := answerMsg(t, "example.com.", 60)
			m.Rcode = dns.RcodeServerFailure
			return m
		}},
		{"nxdomain without soa", func(t *testing.T) *dns.Msg {
			m := new(dns.Msg)
			m.SetQuestion("example.com.", dns.TypeA)
			m.Response = true
			m.Rcode = dns.RcodeNameError
			return m
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := New(8, 1<<20, 0)
			k := keyA(t, "example.com.")
			c.Put(k, tc.msg(t), now)
			if c.Len() != 0 {
				t.Fatal("response should not have been cached")
			}
		})
	}
}

func TestOPTIsStripped(t *testing.T) {
	c := New(8, 1<<20, 0)
	now := time.Unix(0, 0)
	k := keyA(t, "example.com.")

	m := answerMsg(t, "example.com.", 60)
	m.SetEdns0(4096, false) // adds an OPT to Extra
	c.Put(k, m, now)

	got, ok := c.Get(k, now)
	if !ok {
		t.Fatal("entry missing")
	}
	for _, rr := range got.Extra {
		if rr.Header().Rrtype == dns.TypeOPT {
			t.Fatal("OPT must not be stored in the cache")
		}
	}
	if m.IsEdns0() == nil {
		t.Fatal("Put must not mutate the caller's message")
	}
}

func TestGetReturnsIndependentCopy(t *testing.T) {
	c := New(8, 1<<20, 0)
	now := time.Unix(0, 0)
	k := keyA(t, "example.com.")
	c.Put(k, answerMsg(t, "example.com.", 60), now)

	first, _ := c.Get(k, now)
	first.Answer[0].Header().Ttl = 1
	first.Answer = nil

	second, ok := c.Get(k, now)
	if !ok {
		t.Fatal("entry missing")
	}
	if len(second.Answer) != 1 {
		t.Fatal("mutating a returned message corrupted the cache")
	}
	if ttl := second.Answer[0].Header().Ttl; ttl != 60 {
		t.Errorf("TTL = %d, want 60", ttl)
	}
}

func TestLRUEvictsOldest(t *testing.T) {
	c := New(2, 1<<20, 0)
	now := time.Unix(0, 0)

	k1 := keyA(t, "one.example.")
	k2 := keyA(t, "two.example.")
	k3 := keyA(t, "three.example.")

	c.Put(k1, answerMsg(t, "one.example.", 60), now)
	c.Put(k2, answerMsg(t, "two.example.", 60), now)
	// Touch k1 so k2 becomes the least recently used.
	if _, ok := c.Get(k1, now); !ok {
		t.Fatal("k1 missing")
	}
	c.Put(k3, answerMsg(t, "three.example.", 60), now)

	if c.Len() != 2 {
		t.Fatalf("Len = %d, want 2", c.Len())
	}
	if _, ok := c.Get(k2, now); ok {
		t.Error("least recently used entry should have been evicted")
	}
	if _, ok := c.Get(k1, now); !ok {
		t.Error("recently used entry was evicted")
	}
}

func TestTTLClampedToMaximumButNeverRaised(t *testing.T) {
	now := time.Unix(0, 0)

	capped := New(8, 1<<20, 100)
	k := keyA(t, "long.example.")
	capped.Put(k, answerMsg(t, "long.example.", 3600), now)
	got, ok := capped.Get(k, now.Add(50*time.Second))
	if !ok {
		t.Fatal("entry missing")
	}
	// maxTTL bounds how long we keep the entry, not what the authority told the
	// client. The served TTL stays authoritative, only decremented by elapsed.
	if ttl := got.Answer[0].Header().Ttl; ttl != 3550 {
		t.Errorf("TTL = %d, want 3550 (authoritative TTL minus 50 elapsed)", ttl)
	}
	if _, ok := capped.Get(k, now.Add(101*time.Second)); ok {
		t.Error("entry should expire at the clamped maximum")
	}

	short := New(8, 1<<20, 100)
	ks := keyA(t, "short.example.")
	short.Put(ks, answerMsg(t, "short.example.", 5), now)
	got, ok = short.Get(ks, now.Add(time.Second))
	if !ok {
		t.Fatal("entry missing")
	}
	if ttl := got.Answer[0].Header().Ttl; ttl != 4 {
		t.Errorf("TTL = %d, want 4; a small TTL must not be raised", ttl)
	}
}
