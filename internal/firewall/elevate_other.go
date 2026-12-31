//go:build !windows

package firewall

import "errors"

func platformElevated() bool { return false }

func platformRunElevated(string, []string) error {
	return errors.New("firewall: elevation requires Windows")
}
