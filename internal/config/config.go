// Package config defines DoHBridge's settings, their defaults, and validation.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// Package-level defaults. The rate limits are generous for a console and low
// enough that the listener cannot be used as a useful amplifier.
const (
	DefaultPort         = 53
	DefaultSpikeListen  = "127.0.0.1:15353" // 5353 is mDNS
	DefaultMaxTries     = 2
	DefaultMaxEntries   = 8192
	DefaultMaxBytes     = 8 << 20 // 8 MiB
	DefaultMaxTTL       = 86400
	DefaultPerClientQPS = 50
	DefaultBurst        = 100
	DefaultMaxClients   = 4096
)

// Config mirrors %APPDATA%\DoHBridge\config.json. Every field is optional.
type Config struct {
	Listen   Listen   `json:"listen"`
	Upstream Upstream `json:"upstream"`
	Cache    Cache    `json:"cache"`
	Limits   Limits   `json:"limits"`
	Firewall Firewall `json:"firewall"`
}

type Listen struct {
	// Addr forces a bind address. Empty means "auto-select the LAN address".
	Addr string `json:"addr"`
	Port int    `json:"port"`
	// AllowPartial keeps serving TCP when the UDP bind fails because another
	// process already owns the UDP port.
	AllowPartial bool `json:"allowPartial"`
}

type Upstream struct {
	Providers []string         `json:"providers"`
	Custom    []CustomProvider `json:"custom,omitempty"`
	MaxTries  int              `json:"maxTries"`
}

// CustomProvider lets a user add an RFC 8484 endpoint by URL or a plain DNS
// server. Exactly one of URL or Server is set.
//
// Custom providers are authoritative: while at least one is configured, the
// built-in public resolvers are not used. Falling back to a public resolver
// would quietly change the answers a user deliberately configured — the whole
// point of pointing a console at a specific DNS.
type CustomProvider struct {
	Name   string `json:"name"`
	URL    string `json:"url,omitempty"`
	Server string `json:"server,omitempty"`
}

// Firewall controls automatic rule installation.
type Firewall struct {
	// Auto installs the rule on startup, prompting through UAC when needed.
	Auto     bool     `json:"auto"`
	Profiles []string `json:"profiles"`
}

type Cache struct {
	MaxEntries int `json:"maxEntries"`
	MaxBytes   int `json:"maxBytes"`
	MaxTTL     int `json:"maxTTL"`
}

type Limits struct {
	PerClientQPS float64 `json:"perClientQPS"`
	Burst        int     `json:"burst"`
	MaxClients   int     `json:"maxClients"`
}

// Default returns the configuration used when no file exists or a field is
// missing from it.
func Default() Config {
	return Config{
		Listen: Listen{
			Port: DefaultPort,
		},
		Upstream: Upstream{
			Providers: []string{"cloudflare", "google", "quad9"},
			MaxTries:  DefaultMaxTries,
		},
		Cache: Cache{
			MaxEntries: DefaultMaxEntries,
			MaxBytes:   DefaultMaxBytes,
			MaxTTL:     DefaultMaxTTL,
		},
		Limits: Limits{
			PerClientQPS: DefaultPerClientQPS,
			Burst:        DefaultBurst,
			MaxClients:   DefaultMaxClients,
		},
		Firewall: Firewall{
			Auto:     true,
			Profiles: []string{"private", "public"},
		},
	}
}

// DefaultPath returns %APPDATA%\DoHBridge\config.json on Windows.
func DefaultPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "config.json"
	}
	return filepath.Join(dir, "DoHBridge", "config.json")
}

// Load reads path over the defaults. A missing file is not an error.
func Load(path string) (Config, error) {
	cfg := Default()

	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, fmt.Errorf("read config: %w", err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// Validate rejects values that would produce a broken or unsafe listener.
func (c Config) Validate() error {
	if c.Listen.Port < 1 || c.Listen.Port > 65535 {
		return fmt.Errorf("listen.port %d out of range 1-65535", c.Listen.Port)
	}
	if c.Listen.Addr != "" {
		if _, err := netip.ParseAddr(c.Listen.Addr); err != nil {
			return fmt.Errorf("listen.addr %q is not an IP address: %w", c.Listen.Addr, err)
		}
	}
	if len(c.Upstream.Providers) == 0 {
		return errors.New("upstream.providers must not be empty")
	}
	if c.Upstream.MaxTries < 1 {
		return fmt.Errorf("upstream.maxTries %d must be at least 1", c.Upstream.MaxTries)
	}
	if c.Cache.MaxEntries < 1 {
		return fmt.Errorf("cache.maxEntries %d must be at least 1", c.Cache.MaxEntries)
	}
	if c.Cache.MaxBytes < 1 {
		return fmt.Errorf("cache.maxBytes %d must be at least 1", c.Cache.MaxBytes)
	}
	if c.Cache.MaxTTL < 0 {
		return fmt.Errorf("cache.maxTTL %d must not be negative", c.Cache.MaxTTL)
	}
	if c.Limits.PerClientQPS <= 0 {
		return fmt.Errorf("limits.perClientQPS %v must be positive", c.Limits.PerClientQPS)
	}
	if c.Limits.Burst < 1 {
		return fmt.Errorf("limits.burst %d must be at least 1", c.Limits.Burst)
	}
	if c.Limits.MaxClients < 1 {
		return fmt.Errorf("limits.maxClients %d must be at least 1", c.Limits.MaxClients)
	}

	seen := make(map[string]bool, len(c.Upstream.Custom))
	for _, custom := range c.Upstream.Custom {
		name := strings.ToLower(strings.TrimSpace(custom.Name))
		if name == "" {
			return errors.New("upstream.custom entries need a name")
		}
		if seen[name] {
			return fmt.Errorf("duplicate custom provider %q", custom.Name)
		}
		seen[name] = true

		// Format validation (https, address parsing) belongs to
		// bootstrap.FromDefinition, which the app applies per provider so one
		// bad entry is skipped with a warning instead of breaking startup.
		hasURL := strings.TrimSpace(custom.URL) != ""
		hasServer := strings.TrimSpace(custom.Server) != ""
		if hasURL == hasServer {
			return fmt.Errorf("custom provider %q needs exactly one of url or server", custom.Name)
		}
	}

	validProfiles := map[string]bool{"domain": true, "private": true, "public": true}
	for _, p := range c.Firewall.Profiles {
		if !validProfiles[strings.ToLower(p)] {
			return fmt.Errorf("firewall.profiles contains %q; use domain, private, or public", p)
		}
	}

	return nil
}

// Save writes cfg to path, creating the directory when needed.
func Save(path string, cfg Config) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	return nil
}
