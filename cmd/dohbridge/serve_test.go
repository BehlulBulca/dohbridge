package main

import (
	"context"
	"flag"
	"testing"
	"time"

	"github.com/BehlulBulca/dohbridge/internal/config"
)

// TestServeStopsCleanlyOnContextCancel covers the whole serve wiring: provider
// setup, listener startup, signal-equivalent context cancellation, and the
// shutdown path. Cloudflare has pinned addresses, so no network is needed.
func TestServeStopsCleanlyOnContextCancel(t *testing.T) {
	cfg := config.Default()
	cfg.Listen.Addr = "127.0.0.1"
	cfg.Listen.Port = 0
	cfg.Upstream.Providers = []string{"cloudflare"}
	// Never raise a UAC prompt from a test.
	cfg.Firewall.Auto = false

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, testLogger()) }()

	time.Sleep(200 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned %v, want a clean stop", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not stop after context cancellation")
	}
}

func TestApplyListenFlagsPreservesConfigWhenUnset(t *testing.T) {
	cfg := config.Default()
	cfg.Listen.Port = 5454
	cfg.Listen.Addr = "192.168.1.20"
	cfg.Listen.AllowPartial = true
	cfg.Firewall.Auto = false

	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	port := fs.Int("port", config.DefaultPort, "")
	addr := fs.String("addr", "", "")
	allowPartial := fs.Bool("allow-partial", false, "")
	noFirewall := fs.Bool("no-firewall", false, "")
	if err := fs.Parse(nil); err != nil {
		t.Fatalf("Parse: %v", err)
	}

	applyListenFlags(&cfg, fs, *port, *addr, *allowPartial, *noFirewall)

	if cfg.Listen.Port != 5454 {
		t.Errorf("port = %d, want 5454 from config", cfg.Listen.Port)
	}
	if cfg.Listen.Addr != "192.168.1.20" {
		t.Errorf("addr = %q, want 192.168.1.20 from config", cfg.Listen.Addr)
	}
	if !cfg.Listen.AllowPartial {
		t.Error("allowPartial should remain true from config")
	}
	if cfg.Firewall.Auto {
		t.Error("firewall.auto should remain false from config")
	}
}

func TestApplyListenFlagsOverridesWhenExplicitlySet(t *testing.T) {
	cfg := config.Default()
	cfg.Listen.Port = 5454
	cfg.Listen.AllowPartial = true
	cfg.Firewall.Auto = true

	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	port := fs.Int("port", config.DefaultPort, "")
	addr := fs.String("addr", "", "")
	allowPartial := fs.Bool("allow-partial", false, "")
	noFirewall := fs.Bool("no-firewall", false, "")
	if err := fs.Parse([]string{"--port", "5353", "--addr", "127.0.0.1", "--allow-partial=false", "--no-firewall"}); err != nil {
		t.Fatalf("Parse: %v", err)
	}

	applyListenFlags(&cfg, fs, *port, *addr, *allowPartial, *noFirewall)

	if cfg.Listen.Port != 5353 {
		t.Errorf("port = %d, want 5353", cfg.Listen.Port)
	}
	if cfg.Listen.Addr != "127.0.0.1" {
		t.Errorf("addr = %q, want 127.0.0.1", cfg.Listen.Addr)
	}
	if cfg.Listen.AllowPartial {
		t.Error("allowPartial should be overridden to false")
	}
	if cfg.Firewall.Auto {
		t.Error("firewall.auto should be disabled by --no-firewall")
	}
}

func TestAppRebindsOnAddressChange(t *testing.T) {
	cfg := config.Default()
	cfg.Listen.Addr = "127.0.0.1"
	cfg.Listen.Port = 0
	cfg.Upstream.Providers = []string{"cloudflare"}
	cfg.Firewall.Auto = false

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	a, err := newApp(ctx, cfg, testLogger())
	if err != nil {
		t.Fatalf("newApp: %v", err)
	}
	defer a.Close()

	changes := make(chan string, 2)
	a.autoAddr = true
	a.watchAddr = func(context.Context) <-chan string { return changes }

	done := make(chan error, 1)
	go func() { done <- a.Serve(ctx) }()

	// Initial emission with the same address must not rebind or notify.
	changes <- "127.0.0.1"
	// New loopback address triggers a live rebind and emits an update after
	// the new listener is ready.
	changes <- "127.0.0.2"

	select {
	case updated := <-a.AddressUpdates():
		if updated != "127.0.0.2" {
			t.Fatalf("AddressUpdates emitted %q, want 127.0.0.2", updated)
		}
	case err := <-done:
		t.Fatalf("Serve exited prematurely: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for address rebind notification")
	}

	if got := a.Addr(); got != "127.0.0.2" {
		t.Errorf("Addr() = %q, want 127.0.0.2", got)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned %v after cancel", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not stop after cancel")
	}
}
