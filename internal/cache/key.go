// Package cache implements the TTL-aware response cache.
package cache

import (
	"fmt"

	"github.com/miekg/dns"
)

// Key identifies a cacheable question.
//
// The DO and CD bits are part of the key on purpose: RRSIGs appear only when DO
// is set, and CD changes what a validating upstream returns. Omitting either
// would serve wrong answers to DNSSEC clients.
type Key struct {
	Name   string
	Qtype  uint16
	Qclass uint16
	DO     bool
	CD     bool
}

// KeyFor returns the canonical key for m. ok is false when the query must not be
// cached: multiple questions, a non-QUERY opcode, or any EDNS option (client
// subnet included, since the answer may be tailored to it).
func KeyFor(m *dns.Msg) (k Key, ok bool) {
	if m.Opcode != dns.OpcodeQuery || len(m.Question) != 1 {
		return Key{}, false
	}

	if opt := m.IsEdns0(); opt != nil {
		if len(opt.Option) > 0 {
			return Key{}, false
		}
		k.DO = opt.Do()
	}

	q := m.Question[0]
	k.Name = dns.CanonicalName(q.Name)
	k.Qtype = q.Qtype
	k.Qclass = q.Qclass
	k.CD = m.CheckingDisabled
	return k, true
}

func (k Key) String() string {
	do, cd := 0, 0
	if k.DO {
		do = 1
	}
	if k.CD {
		cd = 1
	}
	return fmt.Sprintf("%s|%d|%d|%d|%d", k.Name, k.Qtype, k.Qclass, do, cd)
}
