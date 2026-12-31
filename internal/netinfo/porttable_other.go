//go:build !windows

package netinfo

import "errors"

// FindListeners is only implemented on Windows.
func FindListeners(port int) ([]Owner, error) {
	return nil, errors.New("netinfo: port owner lookup requires Windows")
}
