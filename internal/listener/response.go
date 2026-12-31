package listener

import "github.com/miekg/dns"

// maxUDPPayload is the DNS flag-day size: large enough for modern records,
// small enough to avoid IP fragmentation.
const maxUDPPayload = 1232

// Shape prepares an upstream response for one specific client.
//
// The stored response is shared between clients, so callers must pass a copy.
// This restores the client's ID and question casing, drops the upstream's EDNS
// state, rebuilds it for this client, and truncates for UDP.
func Shape(resp, req *dns.Msg, udp bool) {
	resp.Id = req.Id
	resp.Response = true
	if len(req.Question) == 1 {
		resp.Question = append([]dns.Question(nil), req.Question...)
	}

	// OPT is session state, not answer content.
	stripOPT(resp)

	opt := req.IsEdns0()
	if opt != nil {
		resp.SetEdns0(opt.UDPSize(), opt.Do())
	}

	if !udp {
		return
	}

	size := dns.MinMsgSize
	if opt != nil && int(opt.UDPSize()) > size {
		size = int(opt.UDPSize())
	}
	if size > maxUDPPayload {
		size = maxUDPPayload
	}
	resp.Truncate(size)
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
