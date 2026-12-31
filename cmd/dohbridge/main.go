// Command dohbridge turns a Windows PC into a local DNS server that forwards
// upstream queries over DNS-over-HTTPS.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"github.com/ncruces/zenity"

	"github.com/BehlulBulca/dohbridge/internal/autostart"
	"github.com/BehlulBulca/dohbridge/internal/bootstrap"
	"github.com/BehlulBulca/dohbridge/internal/cache"
	"github.com/BehlulBulca/dohbridge/internal/config"
	"github.com/BehlulBulca/dohbridge/internal/firewall"
	"github.com/BehlulBulca/dohbridge/internal/listener"
	"github.com/BehlulBulca/dohbridge/internal/netinfo"
	"github.com/BehlulBulca/dohbridge/internal/tray"
	"github.com/BehlulBulca/dohbridge/internal/upstream"
)

// version can be overridden at build time with -ldflags "-X main.version=...".
var version = "dev"

const usageText = `DoHBridge — local DNS to DNS-over-HTTPS bridge

Usage:
  dohbridge <command> [flags]

Commands:
  spike      Forward a test query from a loopback port (no admin needed)
  query      Send one plain-DNS query to any server and port
  serve      Serve the LAN on the configured port
  tray       Run the notification-area app (default when double-clicked)
  provider   List, add, or remove a custom DoH provider
  selftest   Probe each configured DoH provider and report latency
  doctor     Print configuration, adapter choice, and port owners
  firewall   Manage the Windows Firewall inbound rule
  autostart  Start at login through the per-user Run key
  version    Print the version

Run "dohbridge <command> -h" for command flags.
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintf(os.Stderr, "dohbridge: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		// Double-clicking the executable starts the notification-area app.
		return runTray([]string{"--background"})
	}

	cmd, rest := args[0], args[1:]
	switch cmd {
	case "spike":
		return runSpike(rest)
	case "query":
		return runQuery(rest)
	case "serve":
		return runServe(rest)
	case "tray":
		return runTray(rest)
	case "provider":
		return runProvider(rest)
	case "selftest":
		return runSelftest(rest)
	case "doctor":
		return runDoctor(rest)
	case "firewall":
		return runFirewall(rest)
	case "autostart":
		return runAutostart(rest)
	case "version":
		fmt.Println("dohbridge", version)
		return nil
	case "help", "-h", "-help", "--help":
		fmt.Print(usageText)
		return nil
	default:
		return fmt.Errorf("unknown command %q (try \"dohbridge help\")", cmd)
	}
}

// flagWasSet reports whether name was passed explicitly, so a default can be
// overridden without overriding the user's choice.
func flagWasSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		l = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

// maxLogBytes bounds the file log. A rotating single backup keeps months of
// query lines from filling the disk.
const maxLogBytes = 5 << 20

// fileLogger is used when there is no console to read, as with a double-clicked
// executable. It writes to %APPDATA%\DoHBridge\dohbridge.log.
func fileLogger(level string) *slog.Logger {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		l = slog.LevelInfo
	}

	path := filepath.Join(filepath.Dir(config.DefaultPath()), "dohbridge.log")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return newLogger(level)
	}
	// Rotate before appending: one backup is enough for a support log.
	if info, err := os.Stat(path); err == nil && info.Size() > maxLogBytes {
		_ = os.Remove(path + ".1")
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return newLogger(level)
	}
	return slog.New(slog.NewTextHandler(f, &slog.HandlerOptions{Level: l}))
}

// customDefinitions converts configured custom providers for bootstrap lookup.
func customDefinitions(cfg config.Config) []bootstrap.Definition {
	defs := make([]bootstrap.Definition, 0, len(cfg.Upstream.Custom))
	for _, c := range cfg.Upstream.Custom {
		defs = append(defs, bootstrap.Definition{Name: c.Name, URL: c.URL, Server: c.Server})
	}
	return defs
}

// resolveProvider finds a built-in or custom provider by name.
func resolveProvider(cfg config.Config, name string) (bootstrap.Provider, bool) {
	return bootstrap.Lookup(name, customDefinitions(cfg))
}

// effectiveProviderNames returns the provider names the pool should use.
//
// Custom providers are authoritative. While one is configured and enabled, the
// built-in public resolvers are left out: silently falling back to Cloudflare or
// Google would change the answers a user deliberately configured (a filtering
// DNS, a LAN resolver, or a block provider), which is exactly what this app must
// not do. With no custom provider, the configured list is used as before.
func effectiveProviderNames(cfg config.Config) []string {
	if len(cfg.Upstream.Custom) == 0 {
		return cfg.Upstream.Providers
	}

	custom := make(map[string]bool, len(cfg.Upstream.Custom))
	for _, c := range cfg.Upstream.Custom {
		custom[strings.ToLower(strings.TrimSpace(c.Name))] = true
	}

	names := make([]string, 0, len(cfg.Upstream.Providers))
	for _, name := range cfg.Upstream.Providers {
		if custom[strings.ToLower(strings.TrimSpace(name))] {
			names = append(names, name)
		}
	}

	// A custom provider exists but none is enabled in upstream.providers. Keep
	// the app serving rather than answering nothing at all.
	if len(names) == 0 {
		return cfg.Upstream.Providers
	}
	return names
}

// buildProviders resolves names to providers, skipping unusable entries so one
// bad config edit cannot take the app down.
func buildProviders(cfg config.Config, names []string, logger *slog.Logger) []*upstream.Provider {
	providers := make([]*upstream.Provider, 0, len(names))
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		key := strings.ToLower(strings.TrimSpace(name))
		if seen[key] {
			continue
		}
		seen[key] = true

		bp, ok := resolveProvider(cfg, name)
		if !ok {
			logger.Warn("skipping unusable provider", "provider", name)
			continue
		}
		providers = append(providers, upstream.NewProvider(bp))
	}
	return providers
}

func providerTargets(providers []*upstream.Provider) []string {
	targets := make([]string, 0, len(providers))
	for _, p := range providers {
		targets = append(targets, p.Target())
	}
	return targets
}

func withSignals() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

// runSpike is the M0 milestone: prove the pinned-IP DoH path end to end.
func runSpike(args []string) error {
	fs := flag.NewFlagSet("spike", flag.ContinueOnError)
	listen := fs.String("listen", config.DefaultSpikeListen, "loopback address to serve on")
	query := fs.String("query", "", "resolve this name once and exit instead of serving")
	provider := fs.String("provider", "cloudflare", "upstream provider name")
	logLevel := fs.String("log-level", "info", "log level: debug, info, warn, error")
	if err := fs.Parse(args); err != nil {
		return err
	}

	logger := newLogger(*logLevel)

	bp, ok := bootstrap.ByName(*provider)
	if !ok {
		return fmt.Errorf("unknown provider %q (try cloudflare, google, quad9)", *provider)
	}

	prov := upstream.NewProvider(bp)
	defer prov.Close()

	ctx, stop := withSignals()
	defer stop()

	pinCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	err := prov.EnsurePins(pinCtx)
	cancel()
	if err != nil {
		return err
	}
	logger.Info("provider ready", "name", prov.Name, "host", prov.Host, "pins", prov.Pins())

	if *query != "" {
		return spikeQuery(ctx, prov, *query)
	}
	return spikeServe(ctx, *listen, prov, prov.Name, logger)
}

// spikeQuery resolves a name once and prints the answer.
func spikeQuery(ctx context.Context, prov *upstream.Provider, name string) error {
	qctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	m.RecursionDesired = true

	resp, err := prov.Exchange(qctx, m)
	if err != nil {
		return err
	}

	fmt.Printf("status: %s (%d answers, %d authority, %d additional)\n",
		rcodeString(resp.Rcode), len(resp.Answer), len(resp.Ns), len(resp.Extra))
	for _, rr := range resp.Answer {
		fmt.Println(rr.String())
	}
	return nil
}

// exchanger is the upstream dependency of the spike server, kept as an
// interface so tests can drive the UDP path without the network.
type exchanger interface {
	Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error)
}

// spikeServe answers plain DNS on a loopback UDP port by forwarding upstream.
func spikeServe(ctx context.Context, listen string, ex exchanger, providerName string, logger *slog.Logger) error {
	pc, err := net.ListenPacket("udp4", listen)
	if err != nil {
		return fmt.Errorf("bind udp %s: %w", listen, err)
	}
	return serveSpikeConn(ctx, pc, ex, providerName, logger)
}

// serveSpikeConn serves on an already-bound socket. The optional started
// callback fires once the server is accepting queries, which tests use as a
// readiness signal.
func serveSpikeConn(ctx context.Context, pc net.PacketConn, ex exchanger, providerName string, logger *slog.Logger, started ...func()) error {
	var notify func()
	if len(started) > 0 {
		notify = started[0]
	}

	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()

		resp, err := ex.Exchange(qctx, r)
		if err != nil {
			logger.Warn("upstream failed", "name", questionName(r), "err", err)
			m := new(dns.Msg)
			m.SetRcode(r, dns.RcodeServerFailure)
			_ = w.WriteMsg(m)
			return
		}

		listener.Shape(resp, r, true)
		if err := w.WriteMsg(resp); err != nil {
			logger.Warn("write response", "name", questionName(r), "err", err)
		}
	})

	srv := &dns.Server{
		PacketConn:        pc,
		Handler:           handler,
		UDPSize:           4096,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		NotifyStartedFunc: notify,
	}

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ActivateAndServe() }()

	logger.Info("spike listening", "addr", pc.LocalAddr().String(), "provider", providerName)

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return srv.ShutdownContext(shutdownCtx)
	case err := <-errCh:
		return err
	}
}

func questionName(m *dns.Msg) string {
	if len(m.Question) == 1 {
		return m.Question[0].Name
	}
	return ""
}

func rcodeString(rc int) string {
	if s, ok := dns.RcodeToString[rc]; ok {
		return s
	}
	return fmt.Sprintf("RCODE%d", rc)
}

// runQuery is a minimal DNS client. Windows' nslookup and Resolve-DnsName
// cannot target a port other than 53, so this is the only way to test the
// spike listener on a high port.
func runQuery(args []string) error {
	fs := flag.NewFlagSet("query", flag.ContinueOnError)
	server := fs.String("server", config.DefaultSpikeListen, "DNS server to query")
	qtype := fs.String("type", "A", "record type, for example A, AAAA, MX, TXT")
	useTCP := fs.Bool("tcp", false, "query over TCP instead of UDP")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: dohbridge query [--server addr] [--type A] name")
	}

	typ, ok := dns.StringToType[strings.ToUpper(*qtype)]
	if !ok {
		return fmt.Errorf("unknown record type %q", *qtype)
	}

	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(fs.Arg(0)), typ)
	m.RecursionDesired = true

	network := "udp4"
	if *useTCP {
		network = "tcp4"
	}
	c := &dns.Client{Net: network, Timeout: 5 * time.Second}
	resp, rtt, err := c.Exchange(m, *server)
	if err != nil {
		return fmt.Errorf("query %s: %w", *server, err)
	}

	fmt.Printf("status: %s (%s)\n", rcodeString(resp.Rcode), rtt.Round(time.Millisecond))
	for _, rr := range resp.Answer {
		fmt.Println(rr.String())
	}
	return nil
}

func applyListenFlags(cfg *config.Config, fs *flag.FlagSet, port int, addr string, allowPartial, noFirewall bool) {
	if flagWasSet(fs, "port") {
		cfg.Listen.Port = port
	}
	if flagWasSet(fs, "addr") {
		cfg.Listen.Addr = addr
	}
	if flagWasSet(fs, "allow-partial") {
		cfg.Listen.AllowPartial = allowPartial
	}
	if noFirewall {
		cfg.Firewall.Auto = false
	}
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	port := fs.Int("port", config.DefaultPort, "UDP/TCP port to listen on")
	addr := fs.String("addr", "", "bind address (default: auto-select the LAN address)")
	allowPartial := fs.Bool("allow-partial", false, "keep serving TCP if the UDP bind fails")
	noFirewall := fs.Bool("no-firewall", false, "skip automatic Windows Firewall rule setup")
	logLevel := fs.String("log-level", "info", "log level: debug, info, warn, error")
	if err := fs.Parse(args); err != nil {
		return err
	}

	logger := newLogger(*logLevel)

	cfg, err := config.Load(config.DefaultPath())
	if err != nil {
		return err
	}
	applyListenFlags(&cfg, fs, *port, *addr, *allowPartial, *noFirewall)
	if err := cfg.Validate(); err != nil {
		return err
	}

	ctx, stop := withSignals()
	defer stop()

	return serve(ctx, cfg, logger)
}

// app owns everything serve and tray need at runtime.
type app struct {
	mu           sync.RWMutex
	addr         string
	port         int
	autoAddr     bool
	allowPartial bool
	pool         *upstream.Pool
	handler      *listener.Handler
	logger       *slog.Logger
	// providerNames are the providers actually in use, in order.
	providerNames []string
	// addrUpdates notifies the tray after the listener has bound a new LAN IP.
	addrUpdates chan string
	// watchAddr reports LAN IP changes; overridden in tests.
	watchAddr func(ctx context.Context) <-chan string
}

// Addr returns the address the listener is currently bound to.
func (a *app) Addr() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.addr
}

func (a *app) setAddr(addr string) {
	a.mu.Lock()
	a.addr = addr
	a.mu.Unlock()
}

// AddressUpdates emits a new LAN IP after the listener has successfully rebound
// to it.
func (a *app) AddressUpdates() <-chan string {
	return a.addrUpdates
}

func (a *app) notifyAddress(addr string) {
	select {
	case a.addrUpdates <- addr:
		return
	default:
	}
	select {
	case <-a.addrUpdates:
	default:
	}
	select {
	case a.addrUpdates <- addr:
	default:
	}
}

// newApp resolves the address, prepares providers, and builds the listener.
func newApp(ctx context.Context, cfg config.Config, logger *slog.Logger) (*app, error) {
	addr := cfg.Listen.Addr
	autoAddr := false

	if addr == "" {
		sel, err := netinfo.Select()
		if err != nil {
			return nil, fmt.Errorf("could not choose a LAN address: %w (pass --addr to override)", err)
		}
		addr = sel.Addr.String()
		autoAddr = true

		logger.Info("selected LAN address",
			"adapter", sel.Name, "ifIndex", sel.IfIndex, "addr", sel.Addr, "reasons", sel.Reasons)
		if !sel.Addr.IsLoopback() {
			logger.Warn("if the console cannot reach this address, Windows Firewall may be blocking the port")
		}
	}

	if cfg.Firewall.Auto {
		rule := firewall.Rule{Port: cfg.Listen.Port, Profiles: cfg.Firewall.Profiles}
		mgr := firewall.NewManager()
		self, _ := os.Executable()

		// Ensure prompts through UAC when the rule is missing, so a first run
		// needs one click rather than an elevated shell.
		ok, err := mgr.Ensure(ctx, rule, self)
		switch {
		case err != nil:
			logger.Warn("firewall setup failed; the console may be blocked", "err", err)
		case !ok:
			logger.Warn("firewall rule is not installed; the console may be blocked")
		default:
			logger.Info("firewall rule ready", "port", rule.Port)
		}
	}

	names := effectiveProviderNames(cfg)
	providers := buildProviders(cfg, names, logger)
	if len(providers) == 0 && len(cfg.Upstream.Custom) > 0 {
		// The custom-only list is unusable. Staying up on the built-ins is
		// better than refusing every query, but say so loudly.
		logger.Warn("no usable custom provider; using the configured built-ins", "providers", cfg.Upstream.Providers)
		providers = buildProviders(cfg, cfg.Upstream.Providers, logger)
	}
	if len(providers) == 0 {
		return nil, errors.New("no usable upstream providers configured")
	}
	active := make([]string, 0, len(providers))
	for _, p := range providers {
		active = append(active, p.Name)
	}
	logger.Info("upstream providers", "active", active, "targets", providerTargets(providers))

	pinCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	for _, p := range providers {
		if err := p.EnsurePins(pinCtx); err != nil {
			logger.Warn("provider has no pinned address and will fail over", "provider", p.Name, "err", err)
		}
	}
	cancel()

	pool := upstream.NewPool(providers, cfg.Upstream.MaxTries)
	go warmProviders(ctx, providers, logger)

	handler := listener.NewHandler(listener.HandlerConfig{
		Cache:       cache.New(cfg.Cache.MaxEntries, cfg.Cache.MaxBytes, uint32(cfg.Cache.MaxTTL)),
		Pool:        pool,
		Limiter:     listener.NewLimiter(cfg.Limits.PerClientQPS, float64(cfg.Limits.Burst), cfg.Limits.MaxClients),
		Logger:      logger,
		BaseContext: ctx,
	})

	a := &app{
		addr:          addr,
		port:          cfg.Listen.Port,
		autoAddr:      autoAddr,
		allowPartial:  cfg.Listen.AllowPartial,
		pool:          pool,
		handler:       handler,
		logger:        logger,
		providerNames: active,
		addrUpdates:   make(chan string, 1),
	}
	if autoAddr {
		a.watchAddr = func(wctx context.Context) <-chan string {
			return watchAddressStrings(wctx, 15*time.Second)
		}
	}
	return a, nil
}

// warmProviders establishes TCP, TLS, and HTTP/2 for each provider in the
// background. Without it the first console query can pay several seconds of
// connection setup and time out.
func warmProviders(ctx context.Context, providers []*upstream.Provider, logger *slog.Logger) {
	wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	for _, p := range providers {
		wg.Add(1)
		go func(p *upstream.Provider) {
			defer wg.Done()
			if err := p.Warm(wctx); err != nil {
				logger.Warn("provider warmup failed", "provider", p.Name, "err", err)
				return
			}
			logger.Debug("provider warm", "provider", p.Name)
		}(p)
	}
	wg.Wait()
}

// Serve blocks until ctx is cancelled or a listener fails. When the LAN IP was
// auto-selected, Serve watches for DHCP address changes and rebinds the
// listener before updating the tray.
func (a *app) Serve(ctx context.Context) error {
	defer close(a.addrUpdates)

	var changes <-chan string
	if a.autoAddr && a.watchAddr != nil {
		changes = a.watchAddr(ctx)
	}

	rebound := false
	for {
		addr := a.Addr()
		listenAddr := net.JoinHostPort(addr, strconv.Itoa(a.port))
		srv := listener.NewServer(listenAddr, a.handler, a.allowPartial, a.logger)

		srvCtx, cancelSrv := context.WithCancel(ctx)
		errCh := make(chan error, 1)
		go func() { errCh <- srv.Serve(srvCtx) }()

		a.logger.Info("serving", "console_dns", listenAddr, "port", a.port)

		select {
		case <-srv.Ready():
			if rebound {
				a.notifyAddress(addr)
				rebound = false
			}
		case err := <-errCh:
			cancelSrv()
			if ctx.Err() != nil {
				a.logger.Info("listener stopped")
				return nil
			}
			a.logger.Error("listener stopped with an error", "err", err)
			return err
		}

		var nextAddr string
		needRebind := false
		for !needRebind {
			select {
			case <-ctx.Done():
				cancelSrv()
				if err := <-errCh; err != nil {
					a.logger.Error("listener stopped with an error", "err", err)
					return err
				}
				a.logger.Info("listener stopped")
				return nil

			case err := <-errCh:
				cancelSrv()
				if err != nil {
					a.logger.Error("listener stopped with an error", "err", err)
					return err
				}
				a.logger.Info("listener stopped")
				return nil

			case candidate, ok := <-changes:
				if !ok {
					changes = nil
					continue
				}
				if candidate == "" || candidate == addr {
					continue
				}
				nextAddr = candidate
				needRebind = true
			}
		}

		a.logger.Info("LAN address changed; rebinding listener", "old", addr, "new", nextAddr)
		cancelSrv()
		if err := <-errCh; err != nil {
			a.logger.Warn("previous listener stopped with an error during rebind", "err", err)
		}
		if ctx.Err() != nil {
			a.logger.Info("listener stopped")
			return nil
		}
		a.setAddr(nextAddr)
		rebound = true
	}
}

// Close releases upstream connections.
func (a *app) Close() error {
	return a.pool.Close()
}

// Test resolves a name through the local listener, exercising the same path a
// console would use.
func (a *app) Test(ctx context.Context) (string, error) {
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	m.RecursionDesired = true

	client := &dns.Client{Net: "udp4", Timeout: 4 * time.Second}
	if deadline, ok := ctx.Deadline(); ok {
		client.Timeout = time.Until(deadline)
	}

	resp, rtt, err := client.Exchange(m, net.JoinHostPort(a.Addr(), strconv.Itoa(a.port)))
	if err != nil {
		return "", err
	}
	if resp.Rcode != dns.RcodeSuccess {
		return "", fmt.Errorf("upstream returned %s", rcodeString(resp.Rcode))
	}
	return fmt.Sprintf("OK %s, %d answers", rtt.Round(time.Millisecond), len(resp.Answer)), nil
}

// watchAddressStrings adapts netinfo.Watch into IP strings for rebind handling.
func watchAddressStrings(ctx context.Context, interval time.Duration) <-chan string {
	out := make(chan string, 1)
	go func() {
		defer close(out)
		for sel := range netinfo.Watch(ctx, interval) {
			select {
			case out <- sel.Addr.String():
			case <-ctx.Done():
				return
			}
		}
	}()
	return out
}

// serve runs the app until ctx is cancelled.
func serve(ctx context.Context, cfg config.Config, logger *slog.Logger) error {
	a, err := newApp(ctx, cfg, logger)
	if err != nil {
		return err
	}
	defer a.Close()
	return a.Serve(ctx)
}

// runTray runs the listener in the background while the notification-area icon
// owns the main goroutine. systray requires the main thread, so this must not
// be moved into a goroutine.
func runTray(args []string) error {
	fs := flag.NewFlagSet("tray", flag.ContinueOnError)
	port := fs.Int("port", config.DefaultPort, "UDP/TCP port to listen on")
	addr := fs.String("addr", "", "bind address (default: auto-select the LAN address)")
	noFirewall := fs.Bool("no-firewall", false, "skip automatic Windows Firewall rule setup")
	background := fs.Bool("background", false, "detach console and log to file (default when double-clicked or at login)")
	logLevel := fs.String("log-level", "info", "log level: debug, info, warn, error")
	if err := fs.Parse(args); err != nil {
		return err
	}

	// Launched by double-click or autostart: there is no terminal to read, so
	// log to a file and detach the console window Windows created.
	bg := *background
	level := *logLevel
	if bg && !flagWasSet(fs, "log-level") {
		// Background mode has no console. Query-level lines are the only way to
		// tell whether a console reaches this PC, so the file log runs at debug.
		level = "debug"
	}
	var logger *slog.Logger
	if bg {
		logger = fileLogger(level)
		detachConsole()
	} else {
		logger = newLogger(level)
	}

	failStartup := func(err error) error {
		logger.Error("startup failed", "err", err)
		if bg {
			showError("DoHBridge", "DoHBridge could not start:\n\n"+err.Error())
		}
		return err
	}

	cfg, err := config.Load(config.DefaultPath())
	if err != nil {
		return failStartup(err)
	}
	applyListenFlags(&cfg, fs, *port, *addr, false, *noFirewall)
	if err := cfg.Validate(); err != nil {
		return failStartup(err)
	}

	ctx, stop := withSignals()
	defer stop()

	a, err := newApp(ctx, cfg, logger)
	if err != nil {
		return failStartup(err)
	}
	defer a.Close()

	serverErr := make(chan error, 1)
	go func() { serverErr <- a.Serve(ctx) }()

	var (
		serveErrMu sync.Mutex
		serveErr   error
	)

	// A dead listener must not leave a healthy-looking icon behind: close the
	// tray and report the failure once Run returns.
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		if err := <-serverErr; err != nil {
			serveErrMu.Lock()
			serveErr = err
			serveErrMu.Unlock()

			logger.Error("listener failed", "err", err)
			stop()
			tray.Quit()
		}
	}()

	ctl := tray.Controller{
		Addr:           a.Addr(),
		Port:           a.port,
		Providers:      a.providerNames,
		Preferred:      a.pool.SetPreferred,
		Test:           a.Test,
		Quit:           stop,
		AddProvider:    addProviderDialog,
		RemoveProvider: removeProviderDialog,
	}
	if a.autoAddr {
		ctl.AddressUpdates = a.AddressUpdates()
	}

	tray.Run(ctx, ctl)
	stop()

	select {
	case <-monitorDone:
	case <-time.After(5 * time.Second):
		return errors.New("server did not stop after the tray closed")
	}

	serveErrMu.Lock()
	err = serveErr
	serveErrMu.Unlock()
	if err != nil {
		showError("DoHBridge", "The DNS listener could not start:\n\n"+err.Error())
		return err
	}
	return nil
}

func runProvider(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: dohbridge provider <list|add|remove> [flags]")
	}
	action, rest := args[0], args[1:]
	path := config.DefaultPath()

	cfg, err := config.Load(path)
	if err != nil {
		return err
	}

	switch action {
	case "list":
		fmt.Println("built-in:")
		for _, p := range bootstrap.Defaults() {
			fmt.Printf("  %-11s %s\n", p.Name, p.URL)
		}
		fmt.Println("custom:")
		if len(cfg.Upstream.Custom) == 0 {
			fmt.Println("  (none)")
		}
		for _, c := range cfg.Upstream.Custom {
			target := c.URL
			if target == "" {
				target = c.Server + " (plain DNS)"
			}
			fmt.Printf("  %-11s %s\n", c.Name, target)
		}
		fmt.Println("in use:")
		for _, name := range effectiveProviderNames(cfg) {
			fmt.Printf("  %s\n", name)
		}
		if len(cfg.Upstream.Custom) > 0 {
			fmt.Println("note: a custom provider is configured, so the built-ins are not used")
		}
		return nil

	case "add":
		if len(rest) < 2 {
			return errors.New("usage: dohbridge provider add <name> <https-url|dns-server>")
		}
		name := strings.TrimSpace(rest[0])
		target := strings.TrimSpace(rest[1])

		if err := addCustomProvider(path, name, target); err != nil {
			return err
		}
		fmt.Printf("added provider %s (%s)\n", name, target)
		if !strings.HasPrefix(strings.ToLower(target), "https://") {
			fmt.Println("warning: plain DNS is unencrypted; your ISP can see and modify these queries")
		}
		fmt.Println("note: built-in providers are no longer used while a custom provider is configured")
		return nil

	case "remove":
		if len(rest) < 1 {
			return errors.New("usage: dohbridge provider remove <name>")
		}
		name := strings.TrimSpace(rest[0])

		if err := removeCustomProvider(path, name); err != nil {
			return err
		}
		fmt.Printf("removed provider %s\n", name)
		return nil

	default:
		return fmt.Errorf("unknown provider command %q (try list, add, remove)", action)
	}
}

func containsFold(values []string, want string) bool {
	for _, v := range values {
		if strings.EqualFold(v, want) {
			return true
		}
	}
	return false
}

// addCustomProvider validates and persists a custom endpoint. target is an
// https URL or a plain DNS server such as 1.1.1.1 or 192.168.1.10:53.
func addCustomProvider(path, name, target string) error {
	target = strings.TrimSpace(target)

	def := bootstrap.Definition{Name: name}
	if strings.HasPrefix(strings.ToLower(target), "https://") {
		def.URL = target
	} else {
		def.Server = target
	}

	if _, err := bootstrap.FromDefinition(def); err != nil {
		return err
	}

	cfg, err := config.Load(path)
	if err != nil {
		return err
	}

	entry := config.CustomProvider{Name: name, URL: def.URL, Server: def.Server}

	replaced := false
	for i := range cfg.Upstream.Custom {
		if strings.EqualFold(cfg.Upstream.Custom[i].Name, name) {
			cfg.Upstream.Custom[i] = entry
			replaced = true
		}
	}
	if !replaced {
		cfg.Upstream.Custom = append(cfg.Upstream.Custom, entry)
	}
	// A custom provider is the user's explicit choice, so it goes first. While
	// any custom provider is configured, the built-ins are not used at all.
	if !containsFold(cfg.Upstream.Providers, name) {
		cfg.Upstream.Providers = append([]string{name}, cfg.Upstream.Providers...)
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	return config.Save(path, cfg)
}

// removeCustomProvider deletes a custom provider from both lists.
func removeCustomProvider(path, name string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}

	custom := cfg.Upstream.Custom[:0]
	for _, c := range cfg.Upstream.Custom {
		if !strings.EqualFold(c.Name, name) {
			custom = append(custom, c)
		}
	}
	cfg.Upstream.Custom = custom

	providers := cfg.Upstream.Providers[:0]
	for _, p := range cfg.Upstream.Providers {
		if !strings.EqualFold(p, name) {
			providers = append(providers, p)
		}
	}
	cfg.Upstream.Providers = providers

	if err := cfg.Validate(); err != nil {
		return err
	}
	return config.Save(path, cfg)
}

func customProviderNames(path string) ([]string, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(cfg.Upstream.Custom))
	for _, c := range cfg.Upstream.Custom {
		names = append(names, c.Name)
	}
	return names, nil
}

// addProviderDialog asks for a name and URL with native dialogs.
func addProviderDialog() {
	const title = "DoHBridge — add provider"
	path := config.DefaultPath()

	name, err := zenity.Entry("Provider name:", zenity.Title(title))
	if err != nil {
		reportDialogError(err)
		return
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}

	target, err := zenity.Entry("DoH URL (https://…) or DNS server (1.1.1.1):",
		zenity.Title(title))
	if err != nil {
		reportDialogError(err)
		return
	}
	target = strings.TrimSpace(target)
	if target == "" {
		return
	}

	if !strings.HasPrefix(strings.ToLower(target), "https://") {
		// Plain DNS is a deliberate choice here, but it defeats the product's
		// main benefit, so it needs an explicit acknowledgement.
		if err := zenity.Question(
			"Queries to a plain DNS server are unencrypted and visible to your ISP.\n\nContinue?",
			zenity.Title("DoHBridge")); err != nil {
			return
		}
	}

	if err := addCustomProvider(path, name, target); err != nil {
		_ = zenity.Error(err.Error(), zenity.Title("DoHBridge"))
		return
	}
	_ = zenity.Info("Provider \""+name+"\" added.\n\nRestart DoHBridge to start using it.",
		zenity.Title("DoHBridge"))
}

// removeProviderDialog offers the configured custom providers for removal.
func removeProviderDialog() {
	path := config.DefaultPath()

	names, err := customProviderNames(path)
	if err != nil {
		_ = zenity.Error(err.Error(), zenity.Title("DoHBridge"))
		return
	}
	if len(names) == 0 {
		_ = zenity.Info("No custom providers are configured.", zenity.Title("DoHBridge"))
		return
	}

	choice, err := zenity.List("Select a custom provider to remove:", names,
		zenity.Title("DoHBridge — remove provider"))
	if err != nil {
		reportDialogError(err)
		return
	}

	if err := zenity.Question("Remove provider \""+choice+"\"?", zenity.Title("DoHBridge")); err != nil {
		return // cancelled
	}
	if err := removeCustomProvider(path, choice); err != nil {
		_ = zenity.Error(err.Error(), zenity.Title("DoHBridge"))
		return
	}
	_ = zenity.Info("Provider \""+choice+"\" removed.\n\nRestart DoHBridge to apply.",
		zenity.Title("DoHBridge"))
}

// reportDialogError ignores cancellation, which is not an error to the user.
func reportDialogError(err error) {
	if errors.Is(err, zenity.ErrCanceled) {
		return
	}
	_ = zenity.Error(err.Error(), zenity.Title("DoHBridge"))
}

// runSelftest probes each provider once and reports latency, so a user can see
// which upstreams their ISP actually allows.
func runSelftest(args []string) error {
	fs := flag.NewFlagSet("selftest", flag.ContinueOnError)
	providers := fs.String("providers", "", "comma-separated provider names (default: all built-in)")
	qname := fs.String("name", "example.com", "name to resolve")
	logLevel := fs.String("log-level", "info", "log level: debug, info, warn, error")
	if err := fs.Parse(args); err != nil {
		return err
	}

	logger := newLogger(*logLevel)

	cfg, err := config.Load(config.DefaultPath())
	if err != nil {
		return err
	}
	custom := customDefinitions(cfg)

	var names []string
	if *providers != "" {
		names = strings.Split(*providers, ",")
	} else {
		for _, p := range bootstrap.Defaults() {
			names = append(names, p.Name)
		}
		for _, c := range cfg.Upstream.Custom {
			names = append(names, c.Name)
		}
	}

	ctx, stop := withSignals()
	defer stop()

	logger.Debug("probing providers", "providers", names, "name", *qname)

	fmt.Printf("%-11s %-9s %8s %8s  %s\n", "PROVIDER", "STATUS", "LATENCY", "ANSWERS", "TARGET")
	failures := 0

	for _, raw := range names {
		pname := strings.TrimSpace(raw)
		bp, ok := bootstrap.Lookup(pname, custom)
		if !ok {
			fmt.Printf("%-11s unknown provider\n", pname)
			failures++
			continue
		}

		prov := upstream.NewProvider(bp)
		start := time.Now()

		qctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		err := prov.EnsurePins(qctx)
		var resp *dns.Msg
		if err == nil {
			m := new(dns.Msg)
			m.SetQuestion(dns.Fqdn(*qname), dns.TypeA)
			m.RecursionDesired = true
			resp, err = prov.Exchange(qctx, m)
		}
		cancel()
		_ = prov.Close()

		if err != nil {
			fmt.Printf("%-11s %-9s %v\n", bp.Name, "FAIL", err)
			failures++
			continue
		}

		target := fmt.Sprint(prov.Pins())
		if prov.IsPlain() {
			target = prov.Address
		}
		fmt.Printf("%-11s %-9s %6dms %8d  %s\n",
			bp.Name, rcodeString(resp.Rcode), time.Since(start).Milliseconds(), len(resp.Answer), target)
	}

	if failures > 0 {
		return fmt.Errorf("%d of %d providers failed", failures, len(names))
	}
	return nil
}

func runFirewall(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: dohbridge firewall <status|add|remove> [flags]")
	}
	action, rest := args[0], args[1:]

	fs := flag.NewFlagSet("firewall "+action, flag.ContinueOnError)
	port := fs.Int("port", config.DefaultPort, "DNS port to allow")
	name := fs.String("name", firewall.DefaultRuleName, "firewall rule name")
	profiles := fs.String("profiles", strings.Join(firewall.DefaultProfiles, ","),
		"comma-separated profiles: domain,private,public")
	if err := fs.Parse(rest); err != nil {
		return err
	}

	rule := firewall.Rule{
		Name:     *name,
		Port:     *port,
		Profiles: splitList(*profiles),
	}
	mgr := firewall.NewManager()

	ctx, stop := withSignals()
	defer stop()

	switch action {
	case "status":
		st, err := mgr.Status(ctx, rule)
		if err != nil {
			return err
		}
		fmt.Printf("rule:      %s\n", rule.Name)
		fmt.Printf("port:      %d\n", rule.Port)
		fmt.Printf("profiles:  %s\n", strings.Join(rule.Profiles, ","))
		fmt.Printf("udp rule:  %t\n", st.UDP)
		fmt.Printf("tcp rule:  %t\n", st.TCP)
		return nil

	case "add":
		if err := mgr.Add(ctx, rule); err != nil {
			printFirewallCommands(mgr, rule)
			return err
		}
		fmt.Println("firewall rules installed")
		return nil

	case "remove":
		if err := mgr.Remove(ctx, rule); err != nil {
			return err
		}
		fmt.Println("firewall rules removed")
		return nil

	default:
		return fmt.Errorf("unknown firewall command %q (try status, add, remove)", action)
	}
}

// printFirewallCommands shows exactly what to run when the process is not
// elevated.
func printFirewallCommands(mgr *firewall.Manager, rule firewall.Rule) {
	fmt.Fprintln(os.Stderr, "run these in an elevated terminal:")
	for _, cmd := range mgr.Commands(rule) {
		fmt.Fprintln(os.Stderr, "  "+cmd)
	}
}

func splitList(s string) []string {
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, strings.ToLower(p))
		}
	}
	return out
}

func runAutostart(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: dohbridge autostart <status|enable|disable> [flags]")
	}
	action, rest := args[0], args[1:]

	fs := flag.NewFlagSet("autostart "+action, flag.ContinueOnError)
	port := fs.Int("port", config.DefaultPort, "override listen port at login (defaults to config.json)")
	if err := fs.Parse(rest); err != nil {
		return err
	}

	mgr := autostart.NewManager()

	switch action {
	case "status":
		command, present, err := mgr.Status()
		if err != nil {
			return err
		}
		if !present {
			fmt.Println("autostart: disabled")
			return nil
		}
		fmt.Printf("autostart: enabled\ncommand:   %s\n", command)
		return nil

	case "enable":
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		cmdArgs := []string{"tray", "--background"}
		if flagWasSet(fs, "port") {
			cmdArgs = append(cmdArgs, "--port", strconv.Itoa(*port))
		}
		command := autostart.CommandLine(exe, cmdArgs)
		if err := mgr.Enable(command); err != nil {
			return err
		}
		fmt.Printf("autostart enabled:\n  %s\n", command)
		return nil

	case "disable":
		if err := mgr.Disable(); err != nil {
			return err
		}
		fmt.Println("autostart disabled")
		return nil

	default:
		return fmt.Errorf("unknown autostart command %q (try status, enable, disable)", action)
	}
}

func runDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	logLevel := fs.String("log-level", "info", "log level: debug, info, warn, error")
	if err := fs.Parse(args); err != nil {
		return err
	}

	path := config.DefaultPath()
	fmt.Printf("config file: %s\n", path)

	cfg, err := config.Load(path)
	if err != nil {
		return err
	}

	addr := cfg.Listen.Addr
	if addr == "" {
		addr = "(auto: LAN address)"
	}
	fmt.Printf("listen:      %s:%d\n", addr, cfg.Listen.Port)

	fmt.Println("network:")
	if sel, err := netinfo.Select(); err != nil {
		fmt.Printf("  adapter:   could not auto-select: %v (use --addr)\n", err)
	} else {
		fmt.Printf("  adapter:   %s (index %d) -> %s\n", sel.Name, sel.IfIndex, sel.Addr)
		fmt.Printf("  prefix:    %s\n", sel.Prefix)
		fmt.Printf("  reasons:   %s\n", strings.Join(sel.Reasons, ", "))
	}

	fmt.Printf("port %d:\n", cfg.Listen.Port)
	if owners, err := netinfo.FindListeners(cfg.Listen.Port); err != nil {
		fmt.Printf("  owner lookup failed: %v\n", err)
	} else if len(owners) == 0 {
		fmt.Println("  free")
	} else {
		for _, o := range owners {
			fmt.Printf("  in use: %s\n", o)
		}
	}

	fmt.Println("providers:")
	for _, p := range bootstrap.Defaults() {
		pins := "resolved at startup"
		if len(p.Pins) > 0 {
			pins = fmt.Sprint(p.Pins)
		}
		fmt.Printf("  %-11s %-22s %s\n", p.Name, p.Host, pins)
	}
	for _, c := range cfg.Upstream.Custom {
		target := c.URL
		if target == "" {
			target = c.Server + " (plain DNS)"
		}
		fmt.Printf("  %-11s %-22s %s\n", c.Name, "custom", target)
	}
	fmt.Printf("  in use:   %s\n", strings.Join(effectiveProviderNames(cfg), ", "))
	if len(cfg.Upstream.Custom) > 0 {
		fmt.Println("  (a custom provider is configured, so built-ins are not used)")
	}

	logger := newLogger(*logLevel)
	logger.Debug("doctor checks complete")
	return nil
}
