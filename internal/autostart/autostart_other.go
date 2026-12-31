//go:build !windows

package autostart

import "errors"

// NewManager returns a manager whose operations fail: autostart is only
// implemented for the Windows Run key.
func NewManager() *Manager {
	fail := func() error { return errors.New("autostart: Windows only") }
	return &Manager{
		Get: func(string) (string, bool, error) {
			return "", false, fail()
		},
		Set:    func(string, string) error { return fail() },
		Delete: func(string) error { return fail() },
	}
}
