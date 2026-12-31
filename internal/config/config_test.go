package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultEnablesAutomaticFirewall(t *testing.T) {
	cfg := Default()
	if !cfg.Firewall.Auto {
		t.Error("firewall.auto should default to true so a double-click works")
	}
	if len(cfg.Firewall.Profiles) == 0 {
		t.Error("firewall.profiles should have a default")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults must validate: %v", err)
	}
}

// Format validation (https, parseable addresses) lives in bootstrap, which skips
// one bad entry instead of failing startup. Config validation only enforces the
// structural rules.
func TestValidateCustomProvidersRequireAName(t *testing.T) {
	cfg := Default()
	cfg.Upstream.Custom = []CustomProvider{{Server: "1.1.1.1"}}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected a validation error")
	}
	if !strings.Contains(err.Error(), "name") {
		t.Errorf("error %q does not mention the missing name", err)
	}
}

func TestValidateAcceptsPlainDNSServer(t *testing.T) {
	cfg := Default()
	cfg.Upstream.Custom = []CustomProvider{{Name: "local", Server: "192.168.1.10"}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("plain DNS provider must validate: %v", err)
	}
}

func TestValidateCustomProviderNeedsExactlyOneTarget(t *testing.T) {
	tests := []struct {
		name   string
		custom CustomProvider
	}{
		{"both", CustomProvider{Name: "x", URL: "https://example.com/dns-query", Server: "1.1.1.1"}},
		{"neither", CustomProvider{Name: "x"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.Upstream.Custom = []CustomProvider{tc.custom}
			if err := cfg.Validate(); err == nil {
				t.Fatal("expected a validation error")
			}
		})
	}
}

func TestValidateRejectsDuplicateCustomNames(t *testing.T) {
	cfg := Default()
	cfg.Upstream.Custom = []CustomProvider{
		{Name: "adguard", URL: "https://dns.adguard-dns.com/dns-query"},
		{Name: "AdGuard", URL: "https://dns.adguard-dns.com/dns-query"},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("duplicate custom names must be rejected")
	}
}

func TestValidateFirewallProfiles(t *testing.T) {
	cfg := Default()
	cfg.Firewall.Profiles = []string{"private", "nowhere"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("unknown firewall profile must be rejected")
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "config.json")

	cfg := Default()
	cfg.Upstream.Custom = []CustomProvider{
		{Name: "adguard", URL: "https://dns.adguard-dns.com/dns-query"},
	}
	cfg.Upstream.Providers = append(cfg.Upstream.Providers, "adguard")
	cfg.Firewall.Auto = false

	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(got.Upstream.Custom) != 1 || got.Upstream.Custom[0].Name != "adguard" {
		t.Errorf("custom providers did not survive the round trip: %+v", got.Upstream.Custom)
	}
	if got.Firewall.Auto {
		t.Error("firewall.auto did not survive the round trip")
	}
	if !contains(got.Upstream.Providers, "adguard") {
		t.Errorf("providers = %v, want adguard included", got.Upstream.Providers)
	}
}

func TestLoadMissingFileUsesDefaults(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "absent.json"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Listen.Port != DefaultPort {
		t.Errorf("port = %d, want %d", cfg.Listen.Port, DefaultPort)
	}
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
