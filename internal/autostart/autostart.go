// Package autostart registers DoHBridge in the per-user Run key so it starts at
// login without an elevated install step.
package autostart

import "strings"

// ValueName is the Run-key value. The per-user key needs no administrator.
const ValueName = "DoHBridge"

// Manager abstracts the registry so the logic can be tested without touching
// the real Run key.
type Manager struct {
	Get    func(name string) (value string, present bool, err error)
	Set    func(name, value string) error
	Delete func(name string) error
}

// CommandLine quotes the executable path so a copy under "Program Files" still
// starts correctly.
func CommandLine(exe string, args []string) string {
	quoted := `"` + exe + `"`
	if len(args) == 0 {
		return quoted
	}
	return quoted + " " + strings.Join(args, " ")
}

// Enable registers command under the Run value.
func (m *Manager) Enable(command string) error {
	return m.Set(ValueName, command)
}

// Disable removes the Run value. It is not an error when nothing is registered.
func (m *Manager) Disable() error {
	return m.Delete(ValueName)
}

// Status reports the registered command, if any.
func (m *Manager) Status() (string, bool, error) {
	return m.Get(ValueName)
}
