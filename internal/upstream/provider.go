package upstream

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/BehlulBulca/dohbridge/internal/bootstrap"
)

// Provider is a single DoH endpoint.
//
// Pinned addresses are dial targets only. TLS is verified against Host, so a
// stale or poisoned pin cannot redirect traffic to an untrusted server.
type Provider struct {
	Name string
	Kind bootstrap.Kind

	// DoH fields.
	Host string
	URL  string

	// Plain DNS field: canonical host:port.
	Address string

	client    *http.Client
	transport *http.Transport
	dialer    net.Dialer
	resolver  *net.Resolver
	roots     *x509.CertPool

	pins atomic.Pointer[[]netip.Addr]
}

// IsPlain reports whether this provider uses unencrypted DNS.
func (p *Provider) IsPlain() bool {
	return p.Kind == bootstrap.KindPlainDNS
}

// Target describes the endpoint for display and logging.
func (p *Provider) Target() string {
	if p.IsPlain() {
		return p.Address
	}
	return p.URL
}

// Option customises a Provider, mainly for tests.
type Option func(*Provider)

// WithRootCAs replaces the trust store, so tests can trust a generated CA.
func WithRootCAs(pool *x509.CertPool) Option {
	return func(p *Provider) { p.roots = pool }
}

// WithResolver replaces the resolver used for one-time pin discovery.
func WithResolver(r *net.Resolver) Option {
	return func(p *Provider) { p.resolver = r }
}

// NewProvider builds a provider with an HTTP/2 transport.
func NewProvider(bp bootstrap.Provider, opts ...Option) *Provider {
	p := &Provider{
		Name:     bp.Name,
		Kind:     bp.Kind,
		Host:     bp.Host,
		URL:      bp.URL,
		Address:  bp.Address,
		resolver: net.DefaultResolver,
		dialer: net.Dialer{
			Timeout:   3 * time.Second,
			KeepAlive: 30 * time.Second,
		},
	}
	for _, o := range opts {
		o(p)
	}
	if len(bp.Pins) > 0 {
		pins := append([]netip.Addr(nil), bp.Pins...)
		p.pins.Store(&pins)
	}

	// Plain DNS needs none of the HTTP machinery.
	if bp.Kind == bootstrap.KindDoH {
		p.transport = p.newTransport()
		p.client = &http.Client{
			Transport: p.transport,
			// A redirect would let a provider move our queries to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
			// Contexts carry the deadlines; a client timeout would only blur them.
		}
	}
	return p
}

// newTransport builds the transport that makes pinned dialing possible.
//
// DialContext is used rather than DialTLSContext on purpose: with a custom
// DialTLSContext, net/http stops managing TLS and silently drops to HTTP/1.1,
// which providers such as Quad9 reject. ForceAttemptHTTP2 re-enables HTTP/2 for
// the same reason.
func (p *Provider) newTransport() *http.Transport {
	return &http.Transport{
		Proxy:                  nil, // never leak queries through HTTP_PROXY
		DialContext:            p.dialContext,
		ForceAttemptHTTP2:      true,
		TLSHandshakeTimeout:    3 * time.Second,
		ResponseHeaderTimeout:  4 * time.Second,
		IdleConnTimeout:        90 * time.Second,
		MaxIdleConns:           8,
		MaxIdleConnsPerHost:    4,
		MaxResponseHeaderBytes: 64 << 10,
		TLSClientConfig: &tls.Config{
			ServerName: p.Host, // the hostname, never the pin
			MinVersion: tls.VersionTLS12,
			RootCAs:    p.roots,
		},
	}
}

// dialContext replaces the connect target with a pinned address while leaving
// the requested hostname in place for certificate verification.
func (p *Provider) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(strings.TrimSuffix(host, "."), strings.TrimSuffix(p.Host, ".")) {
		return nil, fmt.Errorf("refusing to dial unexpected host %q", host)
	}

	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("bad port %q: %w", portStr, err)
	}

	pins := p.pins.Load()
	if pins == nil || len(*pins) == 0 {
		return nil, errors.New("no pinned addresses (call EnsurePins first)")
	}

	// Race the pins. A blackholed address must not consume the whole attempt
	// before the healthy pin is tried.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	type dialResult struct {
		target string
		conn   net.Conn
		err    error
	}
	results := make(chan dialResult, len(*pins))

	for _, ip := range *pins {
		target := netip.AddrPortFrom(ip, uint16(port)).String()
		go func(target string) {
			conn, err := p.dialer.DialContext(ctx, network, target)
			results <- dialResult{target: target, conn: conn, err: err}
		}(target)
	}

	var errs []error
	for range *pins {
		res := <-results
		if res.err == nil {
			cancel()
			// Late successful dials still hold a connection; drain and close.
			go func(remaining int) {
				for range remaining {
					if r := <-results; r.conn != nil {
						_ = r.conn.Close()
					}
				}
			}(len(*pins) - len(errs) - 1)
			return res.conn, nil
		}
		errs = append(errs, fmt.Errorf("dial %s: %w", res.target, res.err))
	}

	return nil, errors.Join(errs...)
}

// Warm performs one query so TCP, TLS, and HTTP/2 are established before a
// client sends its first real query. Cold starts were costing seconds, which is
// long enough for a console's DNS test to give up.
func (p *Provider) Warm(ctx context.Context) error {
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	q.RecursionDesired = true
	_, err := p.Exchange(ctx, q)
	return err
}

// EnsurePins resolves the provider hostname once if no pins were supplied.
//
// This is the only place the system resolver is used. Resolving per query would
// send the user's lookups in plain DNS, which is exactly what this app exists to
// prevent.
func (p *Provider) EnsurePins(ctx context.Context) error {
	if p.IsPlain() {
		return nil
	}
	if pins := p.pins.Load(); pins != nil && len(*pins) > 0 {
		return nil
	}

	addrs, err := p.resolver.LookupNetIP(ctx, "ip4", p.Host)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", p.Host, err)
	}
	if len(addrs) == 0 {
		return fmt.Errorf("resolve %s: no IPv4 addresses", p.Host)
	}

	pins := append([]netip.Addr(nil), addrs...)
	p.pins.Store(&pins)
	return nil
}

// Pins returns a copy of the addresses currently used for dialing.
func (p *Provider) Pins() []netip.Addr {
	pins := p.pins.Load()
	if pins == nil {
		return nil
	}
	return append([]netip.Addr(nil), (*pins)...)
}

// Exchange sends q upstream and returns the response.
func (p *Provider) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	if p.IsPlain() {
		return p.exchangePlain(ctx, q)
	}
	if p.client == nil {
		return nil, fmt.Errorf("doh %s: no HTTP client configured", p.Name)
	}

	body, err := wireQuery(q)
	if err != nil {
		return nil, fmt.Errorf("pack query: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.URL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", mediaType)
	req.Header.Set("Accept", mediaType)

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("doh %s: %w", p.Name, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("doh %s: unexpected status %s", p.Name, resp.Status)
	}
	if ct := strings.ToLower(resp.Header.Get("Content-Type")); !strings.HasPrefix(ct, mediaType) {
		return nil, fmt.Errorf("doh %s: unexpected content type %q", p.Name, ct)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, fmt.Errorf("doh %s: read body: %w", p.Name, err)
	}

	out := new(dns.Msg)
	if err := out.Unpack(data); err != nil {
		return nil, fmt.Errorf("doh %s: unpack response: %w", p.Name, err)
	}
	if !out.Response {
		return nil, fmt.Errorf("doh %s: response bit not set", p.Name)
	}
	if out.Opcode != dns.OpcodeQuery {
		return nil, fmt.Errorf("doh %s: unexpected opcode %d", p.Name, out.Opcode)
	}

	return out, nil
}

// exchangePlain sends ordinary DNS, retrying over TCP when the answer is
// truncated.
func (p *Provider) exchangePlain(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	msg := q.Copy()

	client := &dns.Client{Net: "udp", Timeout: 3 * time.Second}
	resp, _, err := client.ExchangeContext(ctx, msg, p.Address)
	if err != nil {
		return nil, fmt.Errorf("plain dns %s: %w", p.Name, err)
	}

	if resp.Truncated {
		tcp := &dns.Client{Net: "tcp", Timeout: 3 * time.Second}
		resp, _, err = tcp.ExchangeContext(ctx, msg, p.Address)
		if err != nil {
			return nil, fmt.Errorf("plain dns %s (tcp retry): %w", p.Name, err)
		}
	}
	if !resp.Response {
		return nil, fmt.Errorf("plain dns %s: response bit not set", p.Name)
	}
	return resp, nil
}

// Close releases idle connections.
func (p *Provider) Close() error {
	if p.transport != nil {
		p.transport.CloseIdleConnections()
	}
	return nil
}
