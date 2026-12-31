package cache

import (
	"testing"

	"github.com/miekg/dns"
)

func TestKeyForCanonicalizesName(t *testing.T) {
	a := new(dns.Msg)
	a.SetQuestion("Example.COM.", dns.TypeA)
	b := new(dns.Msg)
	b.SetQuestion("example.com.", dns.TypeA)

	ka, ok := KeyFor(a)
	if !ok {
		t.Fatal("simple query should be cacheable")
	}
	kb, _ := KeyFor(b)

	if ka != kb {
		t.Fatalf("keys differ for equivalent names: %v vs %v", ka, kb)
	}
	if ka.Name != "example.com." {
		t.Fatalf("name = %q, want canonical lowercase", ka.Name)
	}
}

func TestKeyForSeparatesTypes(t *testing.T) {
	a := new(dns.Msg)
	a.SetQuestion("example.com.", dns.TypeA)
	aaaa := new(dns.Msg)
	aaaa.SetQuestion("example.com.", dns.TypeAAAA)

	ka, _ := KeyFor(a)
	k4, _ := KeyFor(aaaa)
	if ka == k4 {
		t.Fatal("A and AAAA must not share a cache entry")
	}
}

func TestKeyForSeparatesDOBit(t *testing.T) {
	plain := new(dns.Msg)
	plain.SetQuestion("example.com.", dns.TypeA)

	dnssec := new(dns.Msg)
	dnssec.SetQuestion("example.com.", dns.TypeA)
	dnssec.SetEdns0(4096, true)

	kp, _ := KeyFor(plain)
	kd, _ := KeyFor(dnssec)
	if kp == kd {
		t.Fatal("DO=0 and DO=1 must not share a cache entry")
	}
	if !kd.DO {
		t.Fatal("DO bit was not captured")
	}
}

func TestKeyForRejectsEDNSOptions(t *testing.T) {
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	m.SetEdns0(4096, false)
	opt := m.IsEdns0()
	opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        1,
		SourceNetmask: 24,
		Address:       []byte{192, 168, 1, 0},
	})

	if _, ok := KeyFor(m); ok {
		t.Fatal("a query with client subnet must bypass the cache")
	}
}

func TestKeyForRejectsMultiQuestion(t *testing.T) {
	m := new(dns.Msg)
	m.Question = []dns.Question{
		{Name: "a.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
		{Name: "b.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
	}
	m.Opcode = dns.OpcodeQuery

	if _, ok := KeyFor(m); ok {
		t.Fatal("multi-question queries must not be cached")
	}
}

func TestKeyForRejectsNonQueryOpcode(t *testing.T) {
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	m.Opcode = dns.OpcodeNotify

	if _, ok := KeyFor(m); ok {
		t.Fatal("non-QUERY opcodes must not be cached")
	}
}
