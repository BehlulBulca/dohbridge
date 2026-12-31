package upstream

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// ErrAllOpen is returned when every provider is in cooldown.
var ErrAllOpen = errors.New("upstream: all providers unavailable")

const (
	defaultAttemptTimeout = 2 * time.Second
	defaultTotalBudget    = 4 * time.Second
)

// Pool tries providers in configured order, skipping those whose breaker is
// open. It is deliberately sequential: racing every provider would double
// upstream traffic and leak one query to several operators.
type Pool struct {
	entries  []*entry
	maxTries int
	attempt  time.Duration
	budget   time.Duration

	// preferred is tried first when set; the rest remain as fallback.
	preferred atomic.Pointer[string]
}

type entry struct {
	provider *Provider
	breaker  *breaker
}

// NewPool builds a pool from the given providers.
func NewPool(providers []*Provider, maxTries int) *Pool {
	if maxTries < 1 {
		maxTries = 1
	}
	p := &Pool{
		maxTries: maxTries,
		attempt:  defaultAttemptTimeout,
		budget:   defaultTotalBudget,
	}
	for _, prov := range providers {
		p.entries = append(p.entries, &entry{provider: prov, breaker: newBreaker()})
	}
	return p
}

// Exchange resolves q through the first healthy provider that answers.
func (p *Pool) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	resp, _, err := p.exchange(ctx, q)
	return resp, err
}

// ExchangeProvider also reports which provider answered, for diagnostics.
func (p *Pool) ExchangeProvider(ctx context.Context, q *dns.Msg) (*dns.Msg, string, error) {
	return p.exchange(ctx, q)
}

func (p *Pool) exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, string, error) {
	if len(p.entries) == 0 {
		return nil, "", errors.New("upstream: no providers configured")
	}

	deadline := time.Now().Add(p.budget)

	var errs []error
	tries := 0

	for _, e := range p.ordered() {
		if tries >= p.maxTries {
			break
		}
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		if !e.breaker.allow(time.Now()) {
			continue
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		timeout := min(p.attempt, remaining)

		actx, cancel := context.WithTimeout(ctx, timeout)
		resp, err := e.provider.Exchange(actx, q)
		cancel()

		if err == nil {
			e.breaker.success()
			return resp, e.provider.Name, nil
		}

		e.breaker.failure(time.Now())
		errs = append(errs, fmt.Errorf("%s: %w", e.provider.Name, err))
		tries++
	}

	if len(errs) == 0 {
		return nil, "", ErrAllOpen
	}
	return nil, "", errors.Join(errs...)
}

// SetPreferred puts name first in the failover order. An empty name restores
// the configured order. The provider still participates as a fallback when
// another is preferred.
func (p *Pool) SetPreferred(name string) {
	if name == "" {
		p.preferred.Store(nil)
		return
	}
	p.preferred.Store(&name)
}

// Preferred reports the current preference, or "" when none is set.
func (p *Pool) Preferred() string {
	if v := p.preferred.Load(); v != nil {
		return *v
	}
	return ""
}

func (p *Pool) ordered() []*entry {
	name := p.Preferred()
	if name == "" {
		return p.entries
	}

	ordered := make([]*entry, 0, len(p.entries))
	for _, e := range p.entries {
		if e.provider.Name == name {
			ordered = append(ordered, e)
		}
	}
	for _, e := range p.entries {
		if e.provider.Name != name {
			ordered = append(ordered, e)
		}
	}
	return ordered
}

// Close releases idle connections held by all providers.
func (p *Pool) Close() error {
	var errs []error
	for _, e := range p.entries {
		if err := e.provider.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
