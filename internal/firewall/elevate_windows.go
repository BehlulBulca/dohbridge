//go:build windows

package firewall

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
)

// platformElevated reports whether this process can change firewall policy
// without a UAC prompt.
func platformElevated() bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	return token.IsElevated()
}

// platformRunElevated re-launches exe with the "runas" verb, which is the
// standard Windows way to raise a UAC prompt. It returns once the prompt is
// accepted; the child then runs asynchronously.
func platformRunElevated(exe string, args []string) error {
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	argLine, err := windows.UTF16PtrFromString(joinArgs(args))
	if err != nil {
		return err
	}

	if err := windows.ShellExecute(0, verb, file, argLine, nil, windows.SW_SHOWNORMAL); err != nil {
		return fmt.Errorf("elevation was not granted: %w", err)
	}
	return nil
}

// joinArgs quotes arguments so the elevated child receives them intact.
func joinArgs(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		if a == "" || strings.ContainsAny(a, " \t\"") {
			quoted[i] = `"` + strings.ReplaceAll(a, `"`, `\"`) + `"`
			continue
		}
		quoted[i] = a
	}
	return strings.Join(quoted, " ")
}
