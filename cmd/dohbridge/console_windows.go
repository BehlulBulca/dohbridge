//go:build windows

package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procFreeConsole = windows.NewLazySystemDLL("kernel32.dll").NewProc("FreeConsole")
	procMessageBoxW = windows.NewLazySystemDLL("user32.dll").NewProc("MessageBoxW")
)

// detachConsole releases the console window Explorer created for a
// double-clicked build. When started from an existing terminal, the terminal
// belongs to the shell and stays open.
func detachConsole() {
	_, _, _ = procFreeConsole.Call()
}

// showError displays a modal message box, which is the only way to report a
// startup failure when there is no console (double-clicked executable).
func showError(title, text string) {
	t, _ := windows.UTF16PtrFromString(title)
	m, _ := windows.UTF16PtrFromString(text)

	const (
		mbIconError     = 0x00000010
		mbSetForeground = 0x00010000
	)
	_, _, _ = procMessageBoxW.Call(0,
		uintptr(unsafe.Pointer(m)),
		uintptr(unsafe.Pointer(t)),
		uintptr(mbIconError|mbSetForeground))
}
