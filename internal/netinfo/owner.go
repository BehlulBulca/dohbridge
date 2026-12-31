package netinfo

import (
	"net/netip"
	"strconv"
)

// Owner describes a process holding a local port.
type Owner struct {
	Protocol string // "udp4", "udp6", "tcp4", "tcp6"
	Addr     netip.Addr
	Port     uint16
	PID      uint32
	Image    string
	// Service is filled in when the PID belongs to a Windows service, so the
	// error can name it (for example "Internet Connection Sharing").
	Service string
}

func (o Owner) String() string {
	s := o.Protocol + " " + o.Addr.String() + ":" + strconv.Itoa(int(o.Port))
	s += " pid " + strconv.FormatUint(uint64(o.PID), 10)
	if o.Image != "" {
		s += " " + o.Image
	}
	if o.Service != "" {
		s += " (" + o.Service + ")"
	}
	return s
}
