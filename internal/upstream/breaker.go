package upstream

import (
	"sync"
	"time"
)

const (
	breakerFailureThreshold = 3
	breakerInitialCooldown  = 30 * time.Second
	breakerMaxCooldown      = 5 * time.Minute
)

type breakerState int

const (
	stateClosed breakerState = iota
	stateOpen
	stateHalfOpen
)

// breaker keeps a provider out of rotation after repeated failures and admits
// exactly one probe once the cooldown expires.
type breaker struct {
	mu       sync.Mutex
	state    breakerState
	failures int
	openedAt time.Time
	cooldown time.Duration
	probing  bool
}

func newBreaker() *breaker {
	return &breaker{cooldown: breakerInitialCooldown}
}

// allow reports whether a request may be sent now, transitioning to half-open
// when the cooldown has elapsed.
func (b *breaker) allow(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	switch b.state {
	case stateOpen:
		if now.Sub(b.openedAt) < b.cooldown {
			return false
		}
		b.state = stateHalfOpen
		b.probing = true
		return true
	case stateHalfOpen:
		// Only one probe at a time may test a recovering provider.
		if b.probing {
			return false
		}
		b.probing = true
		return true
	default:
		return true
	}
}

// success closes the breaker and resets its backoff.
func (b *breaker) success() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.state = stateClosed
	b.failures = 0
	b.probing = false
	b.cooldown = breakerInitialCooldown
}

// failure records a transient failure, opening the breaker when the threshold
// is crossed or a half-open probe fails.
func (b *breaker) failure(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.probing = false

	if b.state == stateHalfOpen {
		b.state = stateOpen
		b.openedAt = now
		b.cooldown = min(b.cooldown*2, breakerMaxCooldown)
		return
	}

	b.failures++
	if b.failures >= breakerFailureThreshold {
		b.state = stateOpen
		b.openedAt = now
	}
}
