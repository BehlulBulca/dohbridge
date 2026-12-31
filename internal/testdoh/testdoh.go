// Package testdoh provides a mock DNS-over-HTTPS server for tests.
//
// The server listens on 127.0.0.1 but presents a certificate for "doh.test",
// which is exactly the situation the pinned dialer must handle: the hostname
// never resolves, yet TLS verification still has to succeed.
package testdoh

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const mediaType = "application/dns-message"

// Mode selects how the mock answers a request.
type Mode int

const (
	// ModeOK answers normally.
	ModeOK Mode = iota
	// ModeError500 returns an internal server error.
	ModeError500
	// ModeError429 returns "too many requests".
	ModeError429
	// ModeHang blocks until the request context is cancelled, simulating a
	// blackholed provider.
	ModeHang
	// ModeMalformed returns bytes that are not a DNS message.
	ModeMalformed
	// ModeWrongContentType returns a valid body with the wrong content type.
	ModeWrongContentType
)

// Request records what the last request looked like.
type Request struct {
	Method      string
	Path        string
	ContentType string
	ProtoMajor  int
	// ID is the message ID seen on the wire; it must be zero because the client
	// zeroes it for RFC 8484 cacheability.
	ID uint16
}

// Server is a mock DoH endpoint.
type Server struct {
	TS   *httptest.Server
	CA   *x509.CertPool
	Host string
	Port uint16

	mu        sync.Mutex
	mode      Mode
	responder func(*dns.Msg) *dns.Msg
	last      Request
	hits      atomic.Int64
}

// New starts a mock server and closes it when the test ends.
func New(tb testing.TB) *Server {
	tb.Helper()

	const host = "doh.test"
	cert, pool := generateCert(tb, host)

	s := &Server{Host: host, CA: pool}
	s.responder = defaultReply

	s.TS = httptest.NewUnstartedServer(http.HandlerFunc(s.handle))
	// Both must be set before StartTLS, which copies the TLS config.
	s.TS.EnableHTTP2 = true
	s.TS.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	s.TS.StartTLS()
	tb.Cleanup(s.TS.Close)

	s.Port = uint16(s.TS.Listener.Addr().(*net.TCPAddr).Port)
	return s
}

// URL is the DoH endpoint address, using the hostname the certificate covers.
func (s *Server) URL() string {
	return "https://" + s.Host + ":" + strconv.Itoa(int(s.Port)) + "/dns-query"
}

// Addr is the address the pinned dialer should connect to.
func (s *Server) Addr() netip.Addr {
	return netip.MustParseAddr("127.0.0.1")
}

// Hits reports how many requests reached the server.
func (s *Server) Hits() int64 {
	return s.hits.Load()
}

// SetMode changes the response behaviour.
func (s *Server) SetMode(m Mode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mode = m
}

// SetResponder replaces the DNS responder used in the normal mode.
func (s *Server) SetResponder(f func(*dns.Msg) *dns.Msg) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.responder = f
}

// LastRequest returns the most recent request's observable properties.
func (s *Server) LastRequest() Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 65535))
	if err != nil {
		http.Error(w, "read body", http.StatusBadRequest)
		return
	}

	q := new(dns.Msg)
	if err := q.Unpack(body); err != nil {
		http.Error(w, "bad query", http.StatusBadRequest)
		return
	}

	s.hits.Add(1)

	s.mu.Lock()
	mode := s.mode
	responder := s.responder
	s.last = Request{
		Method:      r.Method,
		Path:        r.URL.Path,
		ContentType: r.Header.Get("Content-Type"),
		ProtoMajor:  r.ProtoMajor,
		ID:          q.Id,
	}
	s.mu.Unlock()

	switch mode {
	case ModeError500:
		http.Error(w, "boom", http.StatusInternalServerError)
		return
	case ModeError429:
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	case ModeHang:
		<-r.Context().Done()
		return
	case ModeMalformed:
		w.Header().Set("Content-Type", mediaType)
		_, _ = w.Write([]byte{0x00, 0x01, 0x02})
		return
	case ModeWrongContentType:
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("not a dns message"))
		return
	}

	resp := responder(q)
	if resp == nil {
		resp = defaultReply(q)
	}
	out, err := resp.Pack()
	if err != nil {
		http.Error(w, "pack response", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", mediaType)
	_, _ = w.Write(out)
}

func defaultReply(q *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(q)
	rr, err := dns.NewRR("example.com. 60 IN A 192.0.2.1")
	if err == nil {
		m.Answer = append(m.Answer, rr)
	}
	return m
}

// generateCert builds a throwaway CA and a leaf certificate for host.
func generateCert(tb testing.TB, host string) (tls.Certificate, *x509.CertPool) {
	tb.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatalf("generate CA key: %v", err)
	}

	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "DoHBridge Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		tb.Fatalf("create CA certificate: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		tb.Fatalf("parse CA certificate: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatalf("generate leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: host},
		DNSNames:              []string{host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		tb.Fatalf("create leaf certificate: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	return tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}, pool
}
