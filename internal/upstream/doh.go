// Package upstream implements the DNS-over-HTTPS client, its health tracking,
// and the provider failover pool.
package upstream

import "github.com/miekg/dns"

// mediaType is the only content type RFC 8484 defines for DoH bodies.
const mediaType = "application/dns-message"

// wireQuery returns the RFC 8484 request body for q.
//
// The message ID is zeroed so identical questions produce identical bodies and
// can share a cache entry; the caller restores the client's ID when shaping the
// response.
func wireQuery(q *dns.Msg) ([]byte, error) {
	out := q.Copy()
	out.Id = 0
	out.Compress = true
	return out.Pack()
}
