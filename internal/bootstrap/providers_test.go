package bootstrap

import "testing"

func TestFromDefinitionDerivesHostname(t *testing.T) {
	p, err := FromDefinition(Definition{
		Name: "AdGuard",
		URL:  "https://dns.adguard-dns.com/dns-query",
	})
	if err != nil {
		t.Fatalf("FromDefinition: %v", err)
	}
	if p.Name != "adguard" {
		t.Errorf("name = %q, want lowercased", p.Name)
	}
	if p.Host != "dns.adguard-dns.com" {
		t.Errorf("host = %q, want the URL hostname", p.Host)
	}
	if len(p.Pins) != 0 {
		t.Errorf("custom providers should have no pins, got %v", p.Pins)
	}
}

func TestFromDefinitionRejectsBadURLs(t *testing.T) {
	tests := []Definition{
		{Name: "x", URL: "http://example.com/dns-query"},
		{Name: "x", URL: "https:///dns-query"},
		{Name: "x", URL: "://nope"},
	}
	for _, def := range tests {
		if _, err := FromDefinition(def); err == nil {
			t.Errorf("FromDefinition(%q) should fail", def.URL)
		}
	}
}

func TestParseServer(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"1.1.1.1", "1.1.1.1:53", false},
		{"1.1.1.1:5353", "1.1.1.1:5353", false},
		{"dns.google", "dns.google:53", false},
		{"::1", "[::1]:53", false},
		{"[::1]:5353", "[::1]:5353", false},
		{"http://example.com", "", true},
		{"1.1.1.1:0", "", true},
		{"1.1.1.1:99999", "", true},
		{"0.0.0.0", "", true},
		{"::", "", true},
		{"224.0.0.1", "", true},
		{"", "", true},
	}

	for _, tc := range tests {
		got, err := ParseServer(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseServer(%q) should fail, got %q", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseServer(%q): %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseServer(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestFromDefinitionPlainServer(t *testing.T) {
	p, err := FromDefinition(Definition{Name: "Local", Server: "192.168.1.10"})
	if err != nil {
		t.Fatalf("FromDefinition: %v", err)
	}
	if p.Kind != KindPlainDNS {
		t.Errorf("kind = %v, want KindPlainDNS", p.Kind)
	}
	if p.Address != "192.168.1.10:53" {
		t.Errorf("address = %q", p.Address)
	}
	if p.Name != "local" {
		t.Errorf("name = %q, want lowercased", p.Name)
	}
}

func TestFromDefinitionRejectsBothTargets(t *testing.T) {
	_, err := FromDefinition(Definition{
		Name:   "x",
		URL:    "https://example.com/dns-query",
		Server: "1.1.1.1",
	})
	if err == nil {
		t.Fatal("a definition with both a URL and a server must fail")
	}
}

func TestLookupPrefersCustomThenBuiltin(t *testing.T) {
	custom := []Definition{{Name: "adguard", URL: "https://dns.adguard-dns.com/dns-query"}}

	if p, ok := Lookup("cloudflare", custom); !ok || p.Name != "cloudflare" {
		t.Errorf("built-in lookup failed: %+v %v", p, ok)
	}
	if p, ok := Lookup("ADGUARD", custom); !ok || p.Host != "dns.adguard-dns.com" {
		t.Errorf("custom lookup failed: %+v %v", p, ok)
	}
	if _, ok := Lookup("missing", custom); ok {
		t.Error("unknown provider should not resolve")
	}
}

func TestLookupCustomShadowsBuiltin(t *testing.T) {
	custom := []Definition{{Name: "cloudflare", URL: "https://shadow.example/dns-query"}}

	p, ok := Lookup("cloudflare", custom)
	if !ok {
		t.Fatal("lookup failed")
	}
	if p.URL != "https://shadow.example/dns-query" {
		t.Errorf("url = %q, want the custom definition, not the built-in", p.URL)
	}
}
