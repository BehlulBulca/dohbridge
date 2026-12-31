package autostart

import (
	"errors"
	"testing"
)

func fakeManager() (*Manager, map[string]string) {
	values := map[string]string{}
	return &Manager{
		Get: func(name string) (string, bool, error) {
			v, ok := values[name]
			return v, ok, nil
		},
		Set: func(name, value string) error {
			values[name] = value
			return nil
		},
		Delete: func(name string) error {
			delete(values, name)
			return nil
		},
	}, values
}

func TestCommandLineQuotesExecutable(t *testing.T) {
	got := CommandLine(`C:\Program Files\DoHBridge\dohbridge.exe`, []string{"serve", "--port", "53"})
	want := `"C:\Program Files\DoHBridge\dohbridge.exe" serve --port 53`
	if got != want {
		t.Errorf("CommandLine = %q, want %q", got, want)
	}

	if got := CommandLine(`C:\dohbridge.exe`, nil); got != `"C:\dohbridge.exe"` {
		t.Errorf("CommandLine without args = %q", got)
	}
}

func TestEnableStatusDisable(t *testing.T) {
	m, values := fakeManager()

	if _, present, _ := m.Status(); present {
		t.Fatal("nothing should be registered yet")
	}

	cmd := CommandLine(`C:\tools\dohbridge.exe`, []string{"serve"})
	if err := m.Enable(cmd); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if values[ValueName] != cmd {
		t.Fatalf("registry value = %q, want %q", values[ValueName], cmd)
	}

	got, present, err := m.Status()
	if err != nil || !present {
		t.Fatalf("Status = %q, %v, %v", got, present, err)
	}
	if got != cmd {
		t.Errorf("Status command = %q, want %q", got, cmd)
	}

	if err := m.Disable(); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	if _, present, _ := m.Status(); present {
		t.Error("value should be gone")
	}
}

func TestDisableIsIdempotent(t *testing.T) {
	m, _ := fakeManager()
	if err := m.Disable(); err != nil {
		t.Fatalf("Disable on empty registry: %v", err)
	}
}

func TestStatusPropagatesErrors(t *testing.T) {
	boom := errors.New("boom")
	m := &Manager{
		Get:    func(string) (string, bool, error) { return "", false, boom },
		Set:    func(string, string) error { return nil },
		Delete: func(string) error { return nil },
	}
	if _, _, err := m.Status(); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want boom", err)
	}
}
