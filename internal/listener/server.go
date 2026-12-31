package listener

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/BehlulBulca/dohbridge/internal/netinfo"
)

// Server owns the UDP and TCP DNS listeners.
type Server struct {
	addr         string
	handler      dns.Handler
	allowPartial bool
	logger       *slog.Logger

	udp *dns.Server
	tcp *dns.Server

	ready chan struct{}
}

// NewServer returns a server that will bind addr when Serve is called.
func NewServer(addr string, handler dns.Handler, allowPartial bool, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		addr:         addr,
		handler:      handler,
		allowPartial: allowPartial,
		logger:       logger,
		ready:        make(chan struct{}),
	}
}

// Ready is closed once both listeners are bound and serving.
func (s *Server) Ready() <-chan struct{} {
	return s.ready
}

// Serve binds both transports and blocks until ctx is cancelled.
//
// Both sockets are bound before either serves so a conflict is reported
// immediately instead of leaving a half-working listener.
func (s *Server) Serve(ctx context.Context) error {
	host, portStr, err := net.SplitHostPort(s.addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", s.addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return fmt.Errorf("invalid port in %q: %w", s.addr, err)
	}

	var (
		pc net.PacketConn
		ln net.Listener
	)
	if port == 0 {
		// Find a port free on both UDP and TCP. A single ephemeral UDP pick can
		// collide with an existing TCP socket on the same port.
		const maxAttempts = 16
		var bindErr error
		for range maxAttempts {
			udpConn, err := net.ListenPacket("udp4", s.addr)
			if err != nil {
				bindErr = err
				break
			}
			chosenPort := udpConn.LocalAddr().(*net.UDPAddr).Port
			candidate := net.JoinHostPort(host, strconv.Itoa(chosenPort))
			tcpLn, err := net.Listen("tcp4", candidate)
			if err == nil {
				pc = udpConn
				ln = tcpLn
				port = chosenPort
				s.addr = candidate
				bindErr = nil
				break
			}
			_ = udpConn.Close()
			bindErr = err
			if !isAddrInUse(err) {
				break
			}
		}
		if bindErr != nil {
			return s.bindError(bindErr, port)
		}
	} else {
		pc, err = net.ListenPacket("udp4", s.addr)
		if err != nil {
			if !(s.allowPartial && isAddrInUse(err)) {
				return s.bindError(err, port)
			}
			s.logger.Warn("UDP bind failed; continuing with TCP only", "err", err)
		}

		ln, err = net.Listen("tcp4", s.addr)
		if err != nil {
			if pc != nil {
				_ = pc.Close()
			}
			return s.bindError(err, port)
		}
	}

	errCh := make(chan error, 2)
	started := make(chan struct{}, 2)
	notifyStarted := func() { started <- struct{}{} }
	expected := 1

	if pc != nil {
		expected++
		s.udp = &dns.Server{
			PacketConn:        pc,
			Handler:           s.handler,
			UDPSize:           4096,
			ReadTimeout:       5 * time.Second,
			WriteTimeout:      5 * time.Second,
			MsgAcceptFunc:     acceptMsg,
			NotifyStartedFunc: notifyStarted,
		}
		go func() { errCh <- s.udp.ActivateAndServe() }()
		s.logger.Info("listening", "proto", "udp", "addr", pc.LocalAddr().String())
	}

	s.tcp = &dns.Server{
		Listener:          ln,
		Handler:           s.handler,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       func() time.Duration { return 30 * time.Second },
		MaxTCPQueries:     100,
		MsgAcceptFunc:     acceptMsg,
		NotifyStartedFunc: notifyStarted,
	}
	go func() { errCh <- s.tcp.ActivateAndServe() }()
	s.logger.Info("listening", "proto", "tcp", "addr", ln.Addr().String())

	// Wait until miekg/dns marks each server started before advertising
	// readiness; otherwise an immediate Shutdown returns "server not started".
	for range expected {
		select {
		case <-started:
		case err := <-errCh:
			_ = s.Close()
			return err
		}
	}

	close(s.ready)

	select {
	case <-ctx.Done():
		return s.Close()
	case err := <-errCh:
		_ = s.Close()
		return err
	}
}

// Close stops both listeners.
func (s *Server) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var errs []error
	if s.udp != nil {
		errs = append(errs, s.udp.ShutdownContext(ctx))
	}
	if s.tcp != nil {
		errs = append(errs, s.tcp.ShutdownContext(ctx))
	}
	return errors.Join(errs...)
}

// UDPAddr reports the bound UDP address, or "" if UDP is not serving.
func (s *Server) UDPAddr() string {
	if s.udp == nil {
		return ""
	}
	return s.udp.PacketConn.LocalAddr().String()
}

// TCPAddr reports the bound TCP address, or "" if TCP is not serving.
func (s *Server) TCPAddr() string {
	if s.tcp == nil {
		return ""
	}
	return s.tcp.Listener.Addr().String()
}

func (s *Server) bindError(err error, port int) error {
	if !isAddrInUse(err) {
		return fmt.Errorf("bind %s: %w", s.addr, err)
	}

	owners, ownerErr := netinfo.FindListeners(port)
	return &PortInUseError{
		Port:   port,
		Owners: owners,
		Detail: ownerErr,
		Err:    err,
	}
}

// PortInUseError explains which process owns the port, so the user can act
// instead of reading a bare "bind failed".
type PortInUseError struct {
	Port   int
	Owners []netinfo.Owner
	// Detail records why the owner lookup failed, if it did.
	Detail error
	Err    error
}

func (e *PortInUseError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "port %d is already in use", e.Port)

	if len(e.Owners) > 0 {
		b.WriteString(": ")
		for i, o := range e.Owners {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(o.String())
		}
	} else if e.Detail != nil {
		fmt.Fprintf(&b, " (owner lookup unavailable: %v)", e.Detail)
	}

	b.WriteString("; stop that service or serve on another port")
	return b.String()
}

func (e *PortInUseError) Unwrap() error {
	return e.Err
}
