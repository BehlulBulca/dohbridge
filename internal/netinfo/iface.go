// Package netinfo selects the LAN interface to bind and identifies the owners
// of a local port.
package netinfo

import (
	"errors"
	"net/netip"
)

// ErrNoSuitableInterface means no adapter gives a usable private address;
// the caller should ask for --addr.
var ErrNoSuitableInterface = errors.New("netinfo: no suitable LAN interface")

// Selection is the adapter and address the listener should bind.
type Selection struct {
	IfIndex int
	Name    string
	Addr    netip.Addr
	Prefix  netip.Prefix
	// Reasons records why this adapter won, so doctor can explain the choice.
	Reasons []string
}

// Select picks the address the console should be pointed at.
func Select() (Selection, error) {
	return platformSelect()
}
