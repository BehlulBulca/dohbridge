package listener

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"

	"github.com/BehlulBulca/dohbridge/internal/cache"
)

// upstreamBudget bounds one resolved query end to end.
const upstreamBudget = 4 * time.Second

// Exchanger resolves a query upstream. It is an interface so the handler can be
// tested without a network.
type Exchanger interface {
	Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error)
}

// providerExchanger is implemented by the pool so query logs can name the
// upstream that answered.
type providerExchanger interface {
	ExchangeProvider(ctx context.Context, q *dns.Msg) (*dns.Msg, string, error)
}

// HandlerConfig wires the handler's dependencies.
type HandlerConfig struct {
	Cache       *cache.Cache
	Pool        Exchanger
	Limiter     *Limiter
	MaxInflight int
	Logger      *slog.Logger
	// BaseContext aborts in-flight upstream work when the server shuts down.
	BaseContext context.Context
}

// Handler answers queries that passed the acceptance checks.
//
// Policy order matters: source filter, then rate limit, then cache, then
// upstream. Filtering before limiting keeps spoofed sources from allocating
// buckets.
type Handler struct {
	cache    *cache.Cache
	pool     Exchanger
	limiter  *Limiter
	inflight chan struct{}
	group    singleflight.Group
	logger   *slog.Logger
	baseCtx  context.Context
}

// NewHandler returns a handler with the given dependencies.
func NewHandler(cfg HandlerConfig) *Handler {
	base := cfg.BaseContext
	if base == nil {
		base = context.Background()
	}
	maxInflight := cfg.MaxInflight
	if maxInflight <= 0 {
		maxInflight = 1024
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &Handler{
		cache:    cfg.Cache,
		pool:     cfg.Pool,
		limiter:  cfg.Limiter,
		inflight: make(chan struct{}, maxInflight),
		logger:   logger,
		baseCtx:  base,
	}
}

// ServeDNS implements dns.Handler.
func (h *Handler) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	start := time.Now()
	client := addrFromNet(w.RemoteAddr())

	logQuery := func(rcode int, cached bool, provider string, out *dns.Msg) {
		attrs := []any{
			"client", client.String(),
			"qname", questionName(r),
			"qtype", qtypeName(r),
			"rcode", dns.RcodeToString[rcode],
			"dur", time.Since(start).Round(time.Millisecond),
			"cached", cached,
		}
		if provider != "" {
			attrs = append(attrs, "provider", provider)
		}
		if out != nil {
			attrs = append(attrs, "answers", len(out.Answer), "truncated", out.Truncated)
		}
		h.logger.Debug("query", attrs...)
	}

	if !Allowed(client) {
		// Untrustworthy source: replying is amplification and advertises a
		// resolver, so drop it silently.
		h.logger.Debug("query dropped", "client", client.String(), "reason", "non-private source")
		return
	}

	if h.limiter != nil && !h.limiter.Allow(client, time.Now()) {
		h.logger.Debug("query refused", "client", client.String(), "reason", "rate limit")
		h.writeRcode(w, r, dns.RcodeRefused)
		return
	}

	if len(r.Question) == 1 {
		switch r.Question[0].Qtype {
		case dns.TypeANY, dns.TypeAXFR, dns.TypeIXFR:
			h.logger.Debug("query refused", "client", client.String(),
				"qname", questionName(r), "qtype", qtypeName(r), "reason", "type not allowed")
			h.writeRcode(w, r, dns.RcodeRefused)
			return
		}
	}

	resp, cached, provider, err := h.resolve(r)
	if err != nil {
		h.logger.Warn("resolve failed",
			"client", client.String(), "qname", questionName(r), "qtype", qtypeName(r), "err", err)
		h.writeRcode(w, r, dns.RcodeServerFailure)
		logQuery(dns.RcodeServerFailure, false, "", nil)
		return
	}

	// The response may be shared with other clients through singleflight or the
	// cache, so shape a private copy.
	out := resp.Copy()
	Shape(out, r, isUDP(w))
	if err := w.WriteMsg(out); err != nil {
		h.logger.Warn("write response", "qname", questionName(r), "err", err)
	}
	logQuery(out.Rcode, cached, provider, out)
}

type resolveResult struct {
	msg      *dns.Msg
	cached   bool
	provider string
}

func (h *Handler) resolve(r *dns.Msg) (*dns.Msg, bool, string, error) {
	key, cacheable := cache.KeyFor(r)
	if !cacheable {
		m, provider, err := h.exchange(r)
		return m, false, provider, err
	}

	if h.cache != nil {
		if m, ok := h.cache.Get(key, time.Now()); ok {
			return m, true, "", nil
		}
	}

	v, err, _ := h.group.Do(key.String(), func() (any, error) {
		// Another caller may have filled the cache while this one waited.
		if h.cache != nil {
			if m, ok := h.cache.Get(key, time.Now()); ok {
				return resolveResult{msg: m, cached: true}, nil
			}
		}

		m, provider, err := h.exchange(r)
		if err != nil {
			return nil, err
		}
		if h.cache != nil {
			h.cache.Put(key, m, time.Now())
		}
		return resolveResult{msg: m, provider: provider}, nil
	})
	if err != nil {
		return nil, false, "", err
	}

	res := v.(resolveResult)
	return res.msg, res.cached, res.provider, nil
}

func (h *Handler) exchange(r *dns.Msg) (*dns.Msg, string, error) {
	if h.pool == nil {
		return nil, "", errors.New("listener: no upstream pool")
	}

	select {
	case h.inflight <- struct{}{}:
		defer func() { <-h.inflight }()
	case <-h.baseCtx.Done():
		return nil, "", h.baseCtx.Err()
	}

	ctx, cancel := context.WithTimeout(h.baseCtx, upstreamBudget)
	defer cancel()

	if pe, ok := h.pool.(providerExchanger); ok {
		return pe.ExchangeProvider(ctx, r)
	}
	m, err := h.pool.Exchange(ctx, r)
	return m, "", err
}

func (h *Handler) writeRcode(w dns.ResponseWriter, r *dns.Msg, rcode int) {
	m := new(dns.Msg)
	m.SetRcode(r, rcode)
	_ = w.WriteMsg(m)
}

func addrFromNet(a net.Addr) netip.Addr {
	var ip net.IP
	switch v := a.(type) {
	case *net.UDPAddr:
		ip = v.IP
	case *net.TCPAddr:
		ip = v.IP
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}
	}
	return addr
}

func isUDP(w dns.ResponseWriter) bool {
	_, ok := w.RemoteAddr().(*net.UDPAddr)
	return ok
}

func questionName(m *dns.Msg) string {
	if len(m.Question) == 1 {
		return m.Question[0].Name
	}
	return ""
}

func qtypeName(m *dns.Msg) string {
	if len(m.Question) != 1 {
		return ""
	}
	qtype := m.Question[0].Qtype
	if name, ok := dns.TypeToString[qtype]; ok {
		return name
	}
	return fmt.Sprintf("TYPE%d", qtype)
}
