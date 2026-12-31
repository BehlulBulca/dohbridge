//go:build windows

package autostart

import (
	"errors"

	"golang.org/x/sys/windows/registry"
)

const runKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`

// NewManager returns a manager backed by HKCU's Run key.
func NewManager() *Manager {
	return &Manager{
		Get: func(name string) (string, bool, error) {
			key, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.QUERY_VALUE)
			if err != nil {
				if errors.Is(err, registry.ErrNotExist) {
					return "", false, nil
				}
				return "", false, err
			}
			defer key.Close()

			value, _, err := key.GetStringValue(name)
			if err != nil {
				if errors.Is(err, registry.ErrNotExist) {
					return "", false, nil
				}
				return "", false, err
			}
			return value, true, nil
		},

		Set: func(name, value string) error {
			key, _, err := registry.CreateKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
			if err != nil {
				return err
			}
			defer key.Close()
			return key.SetStringValue(name, value)
		},

		Delete: func(name string) error {
			key, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
			if err != nil {
				if errors.Is(err, registry.ErrNotExist) {
					return nil
				}
				return err
			}
			defer key.Close()

			if err := key.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
				return err
			}
			return nil
		},
	}
}
