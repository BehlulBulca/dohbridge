// Package bootstrap holds the built-in DoH provider table and the pinned
// addresses used to reach each provider before the machine has working DNS.
package bootstrap

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Kind distinguishes encrypted DoH endpoints from plain DNS servers.
type Kind int

const (
	// KindDoH sends RFC 8484 queries over HTTPS.
	KindDoH Kind = iota
	// KindPlainDNS sends ordinary DNS to a server:port. The ISP can see and
	// modify these queries; it exists for LAN resolvers and testing.
	KindPlainDNS
)

// Provider describes one upstream endpoint.
//
// Pins are dial targets, not trust anchors: the TLS certificate is always
// verified against Host. A provider with no pins is resolved once at startup.
type Provider struct {
	Name string
	Kind Kind

	// DoH fields.
	Host string
	URL  string
	Pins []netip.Addr

	// Plain DNS field: canonical host:port.
	Address string
}

// Defaults returns the built-in providers. They are deliberately spread across
// three independent networks so a single block does not disable the app.
func Defaults() []Provider {
	return []Provider{
		{
			Name: "cloudflare",
			Host: "cloudflare-dns.com",
			URL:  "https://cloudflare-dns.com/dns-query",
			// 104.16.x, deliberately not 1.1.1.1: the anycast resolver IP is the
			// one ISPs commonly block, while this hostname has its own path to
			// the same service.
			Pins: []netip.Addr{
				netip.MustParseAddr("104.16.248.249"),
				netip.MustParseAddr("104.16.249.249"),
			},
		},
		{
			Name: "google",
			Host: "dns.google",
			URL:  "https://dns.google/dns-query",
		},
		{
			Name: "quad9",
			Host: "dns.quad9.net",
			URL:  "https://dns.quad9.net/dns-query",
			// Quad9 requires HTTP/2; an HTTP/1.1 client receives 505.
		},
	}
}

// ByName looks a built-in provider up by its configured name,
// case-insensitively.
func ByName(name string) (Provider, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, p := range Defaults() {
		if p.Name == name {
			return p, true
		}
	}
	return Provider{}, false
}

// Definition is a user-supplied provider. Exactly one of URL or Server is set.
type Definition struct {
	Name   string
	URL    string
	Server string
}

// FromDefinition validates a custom provider. For DoH it derives the hostname,
// which is what TLS verification uses; for plain DNS it canonicalises the
// server address.
func FromDefinition(def Definition) (Provider, error) {
	name := strings.ToLower(strings.TrimSpace(def.Name))
	rawURL := strings.TrimSpace(def.URL)
	rawServer := strings.TrimSpace(def.Server)

	switch {
	case rawURL != "" && rawServer != "":
		return Provider{}, fmt.Errorf("provider %q has both a URL and a server", def.Name)

	case rawURL != "":
		u, err := url.Parse(rawURL)
		if err != nil {
			return Provider{}, fmt.Errorf("provider %q: %w", def.Name, err)
		}
		if !strings.EqualFold(u.Scheme, "https") {
			return Provider{}, fmt.Errorf("provider %q must use https", def.Name)
		}
		host := u.Hostname()
		if host == "" {
			return Provider{}, fmt.Errorf("provider %q has no host", def.Name)
		}
		return Provider{
			Name: name,
			Kind: KindDoH,
			Host: host,
			URL:  rawURL,
			// No pins: the hostname is resolved once at startup and the result
			// is used as the dial target.
		}, nil

	case rawServer != "":
		addr, err := ParseServer(rawServer)
		if err != nil {
			return Provider{}, fmt.Errorf("provider %q: %w", def.Name, err)
		}
		return Provider{Name: name, Kind: KindPlainDNS, Address: addr}, nil

	default:
		return Provider{}, fmt.Errorf("provider %q needs a URL or a DNS server", def.Name)
	}
}

// ParseServer canonicalises a plain DNS server given as an IP or host, with an
// optional port (53 by default).
func ParseServer(server string) (string, error) {
	server = strings.TrimSpace(server)
	if server == "" {
		return "", errors.New("empty DNS server")
	}
	if strings.Contains(server, "://") {
		return "", errors.New("a DNS server must be an address, not a URL")
	}

	host, port, err := net.SplitHostPort(server)
	if err != nil {
		// No port supplied; a bare IPv6 address also lands here.
		host, port = server, "53"
	}
	if host == "" {
		return "", errors.New("DNS server has no host")
	}

	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", fmt.Errorf("invalid port %q", port)
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.IsUnspecified() {
			return "", fmt.Errorf("%s is not a DNS server; use a real address or remove the provider", host)
		}
		if addr.IsMulticast() {
			return "", fmt.Errorf("%s is a multicast address, not a DNS server", host)
		}
	}

	return net.JoinHostPort(host, port), nil
}

// Lookup searches the custom definitions first, then the built-ins. Custom
// providers are the user's explicit choice, so a custom named like a built-in
// replaces it instead of being silently shadowed.
func Lookup(name string, custom []Definition) (Provider, bool) {
	for _, def := range custom {
		if strings.EqualFold(strings.TrimSpace(def.Name), strings.TrimSpace(name)) {
			if p, err := FromDefinition(def); err == nil {
				return p, true
			}
		}
	}
	if p, ok := ByName(name); ok {
		return p, true
	}
	return Provider{}, false
}
