//go:build !windows

package netinfo

import "errors"

func platformSelect() (Selection, error) {
	return Selection{}, errors.New("netinfo: LAN selection requires Windows; pass --addr")
}
