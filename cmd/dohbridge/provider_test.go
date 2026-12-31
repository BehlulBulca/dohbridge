package main

import (
	"path/filepath"
	"testing"

	"github.com/BehlulBulca/dohbridge/internal/config"
)

func tempConfigPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "config.json")
}

func TestAddCustomProviderPersists(t *testing.T) {
	path := tempConfigPath(t)

	if err := addCustomProvider(path, "adguard", "https://dns.adguard-dns.com/dns-query"); err != nil {
		t.Fatalf("addCustomProvider: %v", err)
	}

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Upstream.Custom) != 1 {
		t.Fatalf("got %d custom providers, want 1", len(cfg.Upstream.Custom))
	}
	if cfg.Upstream.Custom[0].Name != "adguard" {
		t.Errorf("name = %q", cfg.Upstream.Custom[0].Name)
	}
	if !containsFold(cfg.Upstream.Providers, "adguard") {
		t.Errorf("providers = %v, want adguard", cfg.Upstream.Providers)
	}

	names, err := customProviderNames(path)
	if err != nil {
		t.Fatalf("customProviderNames: %v", err)
	}
	if len(names) != 1 || names[0] != "adguard" {
		t.Errorf("names = %v", names)
	}
}

func TestAddCustomProviderReplacesSameName(t *testing.T) {
	path := tempConfigPath(t)

	if err := addCustomProvider(path, "custom", "https://one.example/dns-query"); err != nil {
		t.Fatalf("first add: %v", err)
	}
	if err := addCustomProvider(path, "Custom", "https://two.example/dns-query"); err != nil {
		t.Fatalf("second add: %v", err)
	}

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Upstream.Custom) != 1 {
		t.Fatalf("got %d entries, want a replacement not a duplicate", len(cfg.Upstream.Custom))
	}
	if cfg.Upstream.Custom[0].URL != "https://two.example/dns-query" {
		t.Errorf("url = %q, want the second value", cfg.Upstream.Custom[0].URL)
	}
}

func TestAddCustomProviderRejectsBadURL(t *testing.T) {
	path := tempConfigPath(t)
	if err := addCustomProvider(path, "bad", "http://insecure.example/dns-query"); err == nil {
		t.Fatal("plain http must be rejected")
	}
}

func TestAddCustomProviderPlainServer(t *testing.T) {
	path := tempConfigPath(t)

	if err := addCustomProvider(path, "local", "192.168.1.10"); err != nil {
		t.Fatalf("addCustomProvider: %v", err)
	}

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Upstream.Custom) != 1 {
		t.Fatalf("got %d entries, want 1", len(cfg.Upstream.Custom))
	}
	entry := cfg.Upstream.Custom[0]
	if entry.Server != "192.168.1.10" {
		t.Errorf("server = %q", entry.Server)
	}
	if entry.URL != "" {
		t.Errorf("url = %q, want empty for a plain DNS provider", entry.URL)
	}
}

func TestAddCustomProviderRejectsSchemeAsServer(t *testing.T) {
	path := tempConfigPath(t)
	// http:// is not https, so it is treated as a server and must be rejected
	// rather than silently downgraded.
	if err := addCustomProvider(path, "x", "http://example.com/dns-query"); err == nil {
		t.Fatal("http URL must be rejected")
	}
}

func TestAddCustomProviderPrepends(t *testing.T) {
	path := tempConfigPath(t)

	if err := addCustomProvider(path, "first", "https://first.example/dns-query"); err != nil {
		t.Fatalf("add first: %v", err)
	}
	if err := addCustomProvider(path, "second", "https://second.example/dns-query"); err != nil {
		t.Fatalf("add second: %v", err)
	}

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Upstream.Providers[0] != "second" || cfg.Upstream.Providers[1] != "first" {
		t.Errorf("providers = %v, want the newest custom first", cfg.Upstream.Providers)
	}
}

func TestEffectiveProviderNamesExcludesBuiltinsWithCustom(t *testing.T) {
	cfg := config.Default() // cloudflare, google, quad9
	cfg.Upstream.Custom = []config.CustomProvider{{Name: "custom-dns", Server: "198.51.100.10"}}
	cfg.Upstream.Providers = append([]string{"custom-dns"}, cfg.Upstream.Providers...)

	got := effectiveProviderNames(cfg)
	if len(got) != 1 || got[0] != "custom-dns" {
		t.Errorf("effective providers = %v, want only the custom one", got)
	}
}

func TestEffectiveProviderNamesKeepsBuiltinsWithoutCustom(t *testing.T) {
	cfg := config.Default()
	if got := effectiveProviderNames(cfg); len(got) != len(cfg.Upstream.Providers) {
		t.Errorf("effective providers = %v, want %v", got, cfg.Upstream.Providers)
	}
}

func TestEffectiveProviderNamesFallsBackWhenCustomNotEnabled(t *testing.T) {
	cfg := config.Default()
	cfg.Upstream.Custom = []config.CustomProvider{{Name: "unused", Server: "192.168.1.10"}}

	got := effectiveProviderNames(cfg)
	if len(got) != 3 || got[0] != "cloudflare" {
		t.Errorf("effective providers = %v, want the configured built-ins", got)
	}
}

func TestRemoveCustomProvider(t *testing.T) {
	path := tempConfigPath(t)

	if err := addCustomProvider(path, "keep", "https://keep.example/dns-query"); err != nil {
		t.Fatalf("add keep: %v", err)
	}
	if err := addCustomProvider(path, "drop", "https://drop.example/dns-query"); err != nil {
		t.Fatalf("add drop: %v", err)
	}

	if err := removeCustomProvider(path, "drop"); err != nil {
		t.Fatalf("remove: %v", err)
	}

	names, err := customProviderNames(path)
	if err != nil {
		t.Fatalf("customProviderNames: %v", err)
	}
	if len(names) != 1 || names[0] != "keep" {
		t.Errorf("names = %v, want [keep]", names)
	}

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if containsFold(cfg.Upstream.Providers, "drop") {
		t.Errorf("providers still contains drop: %v", cfg.Upstream.Providers)
	}
}
