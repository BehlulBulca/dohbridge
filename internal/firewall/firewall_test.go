package firewall

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// fakeRunner models the two netsh behaviours this package relies on:
// exit code 0 means the rule exists, exit code 1 means it does not.
type fakeRunner struct {
	existing map[string]bool
	failOn   map[string]int
	calls    [][]string
}

func newFakeRunner() *fakeRunner {
	return &fakeRunner{existing: map[string]bool{}, failOn: map[string]int{}}
}

func (f *fakeRunner) Run(_ context.Context, args ...string) (int, string, error) {
	f.calls = append(f.calls, args)

	name := ruleNameFromArgs(args)
	switch {
	case hasArg(args, "show"):
		if f.existing[name] {
			return 0, "Rule Name: " + name, nil
		}
		return 1, "No rules match the specified criteria.", nil
	case hasArg(args, "add"):
		if code := f.failOn[name]; code != 0 {
			return code, "Access is denied.", nil
		}
		f.existing[name] = true
		return 0, "", nil
	case hasArg(args, "delete"):
		delete(f.existing, name)
		return 0, "", nil
	}
	return 1, "", nil
}

func hasArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

func ruleNameFromArgs(args []string) string {
	for _, a := range args {
		if strings.HasPrefix(a, "name=") {
			return strings.TrimPrefix(a, "name=")
		}
	}
	return ""
}

func testRule() Rule {
	return Rule{Port: 53}
}

func TestAddCreatesUDPAndTCPRules(t *testing.T) {
	f := newFakeRunner()
	m := NewManagerWithRunner(f)

	if err := m.Add(context.Background(), testRule()); err != nil {
		t.Fatalf("Add: %v", err)
	}

	if !f.existing["DoHBridge DNS (UDP)"] || !f.existing["DoHBridge DNS (TCP)"] {
		t.Fatalf("both rules should exist, got %v", f.existing)
	}

	var adds [][]string
	for _, call := range f.calls {
		if hasArg(call, "add") {
			adds = append(adds, call)
		}
	}
	if len(adds) != 2 {
		t.Fatalf("made %d add calls, want 2", len(adds))
	}

	joined := strings.Join(adds[0], " ")
	for _, want := range []string{"add", "rule", "dir=in", "action=allow", "localport=53", "profile=private,public", "protocol=UDP"} {
		if !strings.Contains(joined, want) {
			t.Errorf("add command %q missing %q", joined, want)
		}
	}
}

func TestAddIsIdempotent(t *testing.T) {
	f := newFakeRunner()
	f.existing["DoHBridge DNS (UDP)"] = true
	f.existing["DoHBridge DNS (TCP)"] = true
	m := NewManagerWithRunner(f)

	if err := m.Add(context.Background(), testRule()); err != nil {
		t.Fatalf("Add: %v", err)
	}
	for _, call := range f.calls {
		if hasArg(call, "add") {
			t.Fatalf("unexpected add call when rules already exist: %v", call)
		}
	}
}

func TestEnsureSucceedsWhenRulesExist(t *testing.T) {
	f := newFakeRunner()
	f.existing["DoHBridge DNS (UDP)"] = true
	f.existing["DoHBridge DNS (TCP)"] = true
	m := NewManagerWithRunner(f)

	ok, err := m.Ensure(context.Background(), testRule(), "")
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if !ok {
		t.Fatal("Ensure should report success when both rules exist")
	}
}

func TestAddReportsNetSHFailure(t *testing.T) {
	f := newFakeRunner()
	f.failOn["DoHBridge DNS (UDP)"] = 1
	m := NewManagerWithRunner(f)

	err := m.Add(context.Background(), testRule())
	if err == nil {
		t.Fatal("expected an error")
	}

	var ferr *Error
	if !errors.As(err, &ferr) {
		t.Fatalf("err = %T, want *Error", err)
	}
	if ferr.Code != 1 {
		t.Errorf("code = %d, want 1", ferr.Code)
	}
	if !strings.Contains(ferr.Error(), "netsh advfirewall firewall add rule") {
		t.Errorf("error should name the command: %s", ferr.Error())
	}
	if !strings.Contains(ferr.Error(), "Access is denied") {
		t.Errorf("error should carry netsh output: %s", ferr.Error())
	}
	if f.existing["DoHBridge DNS (TCP)"] {
		t.Error("TCP rule must not be attempted after UDP failed")
	}
}

func TestStatusDistinguishesRules(t *testing.T) {
	f := newFakeRunner()
	f.existing["DoHBridge DNS (TCP)"] = true
	m := NewManagerWithRunner(f)

	st, err := m.Status(context.Background(), testRule())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.UDP {
		t.Error("UDP should be absent")
	}
	if !st.TCP {
		t.Error("TCP should be present")
	}
	if !st.Any() {
		t.Error("Any() should report true")
	}
}

func TestRemoveDeletesOnlyExistingRules(t *testing.T) {
	f := newFakeRunner()
	f.existing["DoHBridge DNS (TCP)"] = true
	m := NewManagerWithRunner(f)

	if err := m.Remove(context.Background(), testRule()); err != nil {
		t.Fatalf("Remove: %v", err)
	}

	deletes := 0
	for _, call := range f.calls {
		if hasArg(call, "delete") {
			deletes++
			if !strings.Contains(strings.Join(call, " "), "TCP") {
				t.Errorf("unexpected delete: %v", call)
			}
		}
	}
	if deletes != 1 {
		t.Errorf("made %d delete calls, want 1", deletes)
	}
	if len(f.existing) != 0 {
		t.Errorf("rules remain: %v", f.existing)
	}
}

func TestCommandsAreCopyPasteable(t *testing.T) {
	m := NewManagerWithRunner(newFakeRunner())
	cmds := m.Commands(Rule{Port: 5454})

	if len(cmds) != 2 {
		t.Fatalf("got %d commands, want 2", len(cmds))
	}
	for _, c := range cmds {
		if !strings.HasPrefix(c, "netsh advfirewall firewall add rule") {
			t.Errorf("command %q does not start with netsh", c)
		}
		if !strings.Contains(c, "localport=5454") {
			t.Errorf("command %q missing the port", c)
		}
		if !strings.Contains(c, `name="DoHBridge DNS (`) {
			t.Errorf("command %q must quote the rule name", c)
		}
	}
}

func TestCLIAddArgsPreservesCustomName(t *testing.T) {
	m := NewManagerWithRunner(newFakeRunner())
	args := m.cliAddArgs(Rule{Name: "Custom DNS", Port: 5353, Profiles: []string{"private"}})
	joined := strings.Join(args, " ")
	for _, want := range []string{"firewall add", "--port 5353", "--name Custom DNS", "--profiles private"} {
		if !strings.Contains(joined, want) {
			t.Errorf("cliAddArgs = %q, missing %q", joined, want)
		}
	}
}

func TestCustomRuleNameAndProfiles(t *testing.T) {
	f := newFakeRunner()
	m := NewManagerWithRunner(f)

	rule := Rule{Name: "Custom", Port: 53, Profiles: []string{"private"}}
	if err := m.Add(context.Background(), rule); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if !f.existing["Custom (UDP)"] || !f.existing["Custom (TCP)"] {
		t.Errorf("custom name not applied: %v", f.existing)
	}
	if strings.Contains(strings.Join(f.calls[0], " "), "public") {
		t.Error("profiles were not respected")
	}
}
