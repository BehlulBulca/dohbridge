// Package tray presents DoHBridge's status in the notification area.
package tray

import (
	"context"
	"fmt"
	"sync"
	"time"

	"fyne.io/systray"
)

// Controller is everything the tray needs from the running app.
type Controller struct {
	// Addr is the LAN address the console should be pointed at.
	Addr string
	Port int
	// Providers are the configured provider names, shown in a submenu.
	Providers []string
	// Preferred sets the provider to try first; "" restores failover order.
	Preferred func(name string)
	// Test resolves a name through the local listener.
	Test func(ctx context.Context) (string, error)
	// Quit stops the application.
	Quit func()
	// AddProvider opens a dialog for a new custom DoH provider.
	AddProvider func()
	// RemoveProvider opens a dialog listing custom providers to delete.
	RemoveProvider func()
	// AddressUpdates emits a new address when the LAN address changes.
	AddressUpdates <-chan string
}

// Run blocks on the main goroutine until the user quits.
//
// systray requires the main thread, so Run must be called directly from main
// and never from a goroutine.
func Run(ctx context.Context, ctl Controller) {
	systray.Run(func() { onReady(ctx, ctl) }, func() {})
}

// Quit asks the tray to exit. It is safe to call from any goroutine.
func Quit() {
	systray.Quit()
}

func onReady(ctx context.Context, ctl Controller) {
	systray.SetIcon(iconBytes())
	setTooltip(ctl.Addr)

	addrItem := systray.AddMenuItem("Console DNS: "+ctl.Addr,
		"Enter this address as the console's DNS server")
	addrItem.Disable()

	portItem := systray.AddMenuItem(fmt.Sprintf("Port: %d", ctl.Port), "")
	portItem.Disable()

	systray.AddSeparator()

	statusItem := systray.AddMenuItem("Status: serving", "DoHBridge is answering DNS queries")
	statusItem.Disable()

	testItem := systray.AddMenuItem("Test query", "Resolve example.com through this app")
	resultItem := systray.AddMenuItem("Last test: not run", "")
	resultItem.Disable()

	systray.AddSeparator()

	prefMenu := systray.AddMenuItem("Preferred provider", "Try this provider first, then fail over")
	autoItem := prefMenu.AddSubMenuItemCheckbox("Auto (failover)", "", true)

	providerItems := make(map[string]*systray.MenuItem, len(ctl.Providers))
	for _, name := range ctl.Providers {
		providerItems[name] = prefMenu.AddSubMenuItemCheckbox(name, "", false)
	}

	if ctl.AddProvider != nil || ctl.RemoveProvider != nil {
		systray.AddSeparator()
	}
	if ctl.AddProvider != nil {
		item := systray.AddMenuItem("Add custom provider…", "Enter a name and a DoH URL")
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-item.ClickedCh:
					ctl.AddProvider()
				}
			}
		}()
	}
	if ctl.RemoveProvider != nil {
		item := systray.AddMenuItem("Remove custom provider…", "Delete a custom DoH provider")
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-item.ClickedCh:
					ctl.RemoveProvider()
				}
			}
		}()
	}

	systray.AddSeparator()
	quitItem := systray.AddMenuItem("Quit", "Stop DoHBridge")

	var (
		addrMu      sync.RWMutex
		currentAddr = ctl.Addr
	)
	getAddr := func() string {
		addrMu.RLock()
		defer addrMu.RUnlock()
		return currentAddr
	}
	setAddr := func(addr string) {
		addrMu.Lock()
		currentAddr = addr
		addrMu.Unlock()
	}

	go handleTest(ctx, ctl, getAddr, testItem, resultItem)
	go handlePreferred(ctx, ctl, autoItem, providerItems)
	go handleAddressUpdates(ctx, ctl, setAddr, addrItem)

	go func() {
		select {
		case <-ctx.Done():
			systray.Quit()
		case <-quitItem.ClickedCh:
			ctl.Quit()
			systray.Quit()
		}
	}()
}

func handleTest(ctx context.Context, ctl Controller, getAddr func() string, trigger, result *systray.MenuItem) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-trigger.ClickedCh:
			result.SetTitle("Last test: running…")

			testCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			summary, err := ctl.Test(testCtx)
			cancel()

			if err != nil {
				result.SetTitle("Last test: failed")
				setTooltip(getAddr() + " — test failed")
				continue
			}
			result.SetTitle("Last test: " + summary)
			setTooltip(getAddr())
		}
	}
}

func handlePreferred(ctx context.Context, ctl Controller, auto *systray.MenuItem, items map[string]*systray.MenuItem) {
	// One goroutine per provider: select cannot be built over a map of channels.
	for name, item := range items {
		go func(name string, item *systray.MenuItem) {
			for {
				select {
				case <-ctx.Done():
					return
				case <-item.ClickedCh:
					ctl.Preferred(name)
					uncheckAll(items)
					item.Check()
					auto.Uncheck()
				}
			}
		}(name, item)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-auto.ClickedCh:
			ctl.Preferred("")
			uncheckAll(items)
			auto.Check()
		}
	}
}

func handleAddressUpdates(ctx context.Context, ctl Controller, setAddr func(string), item *systray.MenuItem) {
	if ctl.AddressUpdates == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case addr, ok := <-ctl.AddressUpdates:
			if !ok {
				return
			}
			setAddr(addr)
			item.SetTitle("Console DNS: " + addr)
			item.SetTooltip("Update the console to " + addr)
			setTooltip(addr)
		}
	}
}

func uncheckAll(items map[string]*systray.MenuItem) {
	for _, item := range items {
		item.Uncheck()
	}
}

func setTooltip(addr string) {
	systray.SetTooltip("DoHBridge — console DNS " + addr)
}
