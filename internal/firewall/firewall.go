// Package firewall manages the inbound rule that lets a console reach the
// listener.
//
// Rules are created with netsh and verified by exit code only. netsh output is
// localized, so it is shown to the user but never parsed.
package firewall

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// DefaultRuleName is deliberately not "dohbridge.exe": Windows may already
// carry program-scoped rules under the executable's name.
const DefaultRuleName = "DoHBridge DNS"

// DefaultProfiles includes Public because the console often sits on a network
// Windows classifies as Public. The listener still answers only RFC 1918
// sources, so this does not expose an open resolver.
var DefaultProfiles = []string{"private", "public"}

// Rule describes the inbound allowance for the DNS listener.
type Rule struct {
	Name     string
	Port     int
	Profiles []string
}

func (r Rule) withDefaults() Rule {
	if r.Name == "" {
		r.Name = DefaultRuleName
	}
	if len(r.Profiles) == 0 {
		r.Profiles = DefaultProfiles
	}
	return r
}

// ruleName is per protocol because one netsh rule cannot cover both UDP and TCP.
func (r Rule) ruleName(protocol string) string {
	return fmt.Sprintf("%s (%s)", r.Name, protocol)
}

// Runner executes a command and reports its exit code. It exists so tests can
// verify behaviour without touching the real firewall.
type Runner interface {
	Run(ctx context.Context, args ...string) (code int, output string, err error)
}

type execRunner struct {
	path string
}

func (e execRunner) Run(ctx context.Context, args ...string) (int, string, error) {
	if runtime.GOOS != "windows" {
		return -1, "", errors.New("firewall: Windows only")
	}
	cmd := exec.CommandContext(ctx, e.path, args...)
	out, err := cmd.CombinedOutput()

	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), string(out), nil
	}
	if err != nil {
		return -1, string(out), err
	}
	return 0, string(out), nil
}

// Manager talks to the Windows firewall.
type Manager struct {
	run Runner
}

// NewManager returns a manager backed by netsh.
func NewManager() *Manager {
	return &Manager{run: execRunner{path: "netsh"}}
}

// NewManagerWithRunner is for tests.
func NewManagerWithRunner(r Runner) *Manager {
	return &Manager{run: r}
}

// Status reports which per-protocol rules currently exist.
type Status struct {
	UDP bool
	TCP bool
}

// Any reports whether at least one rule exists.
func (s Status) Any() bool { return s.UDP || s.TCP }

// Status checks both rules.
func (m *Manager) Status(ctx context.Context, r Rule) (Status, error) {
	r = r.withDefaults()

	var st Status
	for protocol, present := range map[string]*bool{"UDP": &st.UDP, "TCP": &st.TCP} {
		code, _, err := m.run.Run(ctx, "advfirewall", "firewall", "show", "rule", "name="+r.ruleName(protocol))
		if err != nil {
			return st, fmt.Errorf("firewall: query %s rule: %w", protocol, err)
		}
		// netsh exits 1 when no rule matches. Any other code is treated as
		// "not present" too, so a missing rule never blocks startup.
		*present = code == 0
	}
	return st, nil
}

// Add creates whichever rules are missing. It is idempotent and requires an
// elevated process.
func (m *Manager) Add(ctx context.Context, r Rule) error {
	r = r.withDefaults()

	st, err := m.Status(ctx, r)
	if err != nil {
		return err
	}

	for _, item := range []struct {
		protocol string
		present  bool
	}{{"UDP", st.UDP}, {"TCP", st.TCP}} {
		if item.present {
			continue
		}
		args := m.addArgs(r, item.protocol)
		code, out, err := m.run.Run(ctx, args...)
		if err != nil {
			return fmt.Errorf("firewall: %w", err)
		}
		if code != 0 {
			return &Error{Args: args, Code: code, Output: out}
		}
	}
	return nil
}

// Ensure installs the rules, asking Windows for elevation through a UAC prompt
// when the current process is not elevated. self is the executable to re-launch
// elevated; pass os.Executable().
func (m *Manager) Ensure(ctx context.Context, r Rule, self string) (bool, error) {
	r = r.withDefaults()

	st, err := m.Status(ctx, r)
	if err != nil {
		return false, err
	}
	if st.UDP && st.TCP {
		return true, nil
	}

	if platformElevated() {
		if err := m.Add(ctx, r); err != nil {
			return false, err
		}
		return m.waitReady(ctx, r, 5*time.Second)
	}

	if self == "" {
		return false, errors.New("firewall: rule missing; run elevated or add it manually")
	}
	if err := platformRunElevated(self, m.cliAddArgs(r)); err != nil {
		return false, err
	}
	return m.waitReady(ctx, r, 30*time.Second)
}

// cliAddArgs is the argument list the elevated copy of this binary runs.
func (m *Manager) cliAddArgs(r Rule) []string {
	args := []string{"firewall", "add", "--port", strconv.Itoa(r.Port)}
	if r.Name != "" && r.Name != DefaultRuleName {
		args = append(args, "--name", r.Name)
	}
	if len(r.Profiles) > 0 {
		args = append(args, "--profiles", strings.Join(r.Profiles, ","))
	}
	return args
}

func (m *Manager) waitReady(ctx context.Context, r Rule, timeout time.Duration) (bool, error) {
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	for {
		st, err := m.Status(ctx, r)
		if err != nil {
			return false, err
		}
		if st.UDP && st.TCP {
			return true, nil
		}
		if time.Now().After(deadline) {
			return false, errors.New("firewall: rule did not appear (elevation may have been declined)")
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-ticker.C:
		}
	}
}

// Remove deletes whichever rules exist.
func (m *Manager) Remove(ctx context.Context, r Rule) error {
	st, err := m.Status(ctx, r)
	if err != nil {
		return err
	}
	r = r.withDefaults()

	for _, item := range []struct {
		protocol string
		present  bool
	}{{"UDP", st.UDP}, {"TCP", st.TCP}} {
		if !item.present {
			continue
		}
		args := m.deleteArgs(r, item.protocol)
		code, out, err := m.run.Run(ctx, args...)
		if err != nil {
			return fmt.Errorf("firewall: %w", err)
		}
		if code != 0 {
			return &Error{Args: args, Code: code, Output: out}
		}
	}
	return nil
}

// Commands returns the netsh commands Add would run, for display and for users
// who prefer to run them elevated themselves.
func (m *Manager) Commands(r Rule) []string {
	r = r.withDefaults()
	out := make([]string, 0, 2)
	for _, protocol := range []string{"UDP", "TCP"} {
		args := m.addArgs(r, protocol)
		formatted := make([]string, len(args))
		for i, a := range args {
			formatted[i] = formatNetshArg(a)
		}
		out = append(out, "netsh "+strings.Join(formatted, " "))
	}
	return out
}

// formatNetshArg quotes values containing spaces or shell metacharacters so the
// rendered command can be pasted into either cmd.exe or PowerShell.
func formatNetshArg(arg string) string {
	if k, v, ok := strings.Cut(arg, "="); ok && strings.ContainsAny(v, " \t()\"") {
		return k + `="` + strings.ReplaceAll(v, `"`, `\"`) + `"`
	}
	if strings.ContainsAny(arg, " \t()\"") {
		return `"` + strings.ReplaceAll(arg, `"`, `\"`) + `"`
	}
	return arg
}

func (m *Manager) addArgs(r Rule, protocol string) []string {
	return []string{
		"advfirewall", "firewall", "add", "rule",
		"name=" + r.ruleName(protocol),
		"dir=in",
		"action=allow",
		"protocol=" + protocol,
		"localport=" + strconv.Itoa(r.Port),
		"profile=" + strings.Join(r.Profiles, ","),
	}
}

func (m *Manager) deleteArgs(r Rule, protocol string) []string {
	return []string{
		"advfirewall", "firewall", "delete", "rule",
		"name=" + r.ruleName(protocol),
	}
}

// Error carries a failed netsh invocation. Output is preserved verbatim,
// including its localized text, for the user to read.
type Error struct {
	Args   []string
	Code   int
	Output string
}

func (e *Error) Error() string {
	cmd := "netsh " + strings.Join(e.Args, " ")
	if msg := strings.TrimSpace(e.Output); msg != "" {
		return fmt.Sprintf("%s failed (exit %d): %s", cmd, e.Code, msg)
	}
	return fmt.Sprintf("%s failed (exit %d)", cmd, e.Code)
}
