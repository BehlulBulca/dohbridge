//go:build windows

package listener

import (
	"errors"
	"syscall"

	"golang.org/x/sys/windows"
)

// isAddrInUse reports a bind conflict.
//
// Windows reports WSAEADDRINUSE (10048), which is NOT what syscall.EADDRINUSE
// holds on this platform (Go maps that to a synthetic 0x20000000-based value),
// so comparing against syscall.EADDRINUSE alone silently misses every real
// conflict. The message text cannot be parsed either: it is localized.
func isAddrInUse(err error) bool {
	return errors.Is(err, windows.WSAEADDRINUSE) || errors.Is(err, syscall.EADDRINUSE)
}
