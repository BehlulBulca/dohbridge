package listener

import "github.com/miekg/dns"

const (
	// qrBit marks a response.
	qrBit = 1 << 15
	// tcBit marks a truncated message.
	tcBit = 1 << 9
)

// acceptMsg decides which messages reach the handler. It runs before any
// parsing, so it must only look at the header.
//
// Rejections become the matching rcode: MsgReject yields FORMERR and
// MsgRejectNotImplemented yields NOTIMP.
func acceptMsg(dh dns.Header) dns.MsgAcceptAction {
	if dh.Bits&qrBit != 0 {
		return dns.MsgIgnore // a response, not a query
	}
	if dh.Bits&tcBit != 0 {
		return dns.MsgReject // a truncated query is nonsense
	}
	if dh.Qdcount != 1 {
		return dns.MsgReject
	}
	if dh.Ancount != 0 || dh.Nscount != 0 {
		return dns.MsgReject
	}
	// EDNS adds one additional record and TSIG another.
	if dh.Arcount > 2 {
		return dns.MsgReject
	}

	opcode := int(dh.Bits>>11) & 0xF
	if opcode != dns.OpcodeQuery {
		return dns.MsgRejectNotImplemented
	}
	return dns.MsgAccept
}
