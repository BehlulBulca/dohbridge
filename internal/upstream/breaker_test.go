package upstream

import (
	"testing"
	"time"
)

func TestBreakerOpensAfterThreshold(t *testing.T) {
	b := newBreaker()
	now := time.Unix(0, 0)

	for i := 0; i < breakerFailureThreshold; i++ {
		if !b.allow(now) {
			t.Fatalf("failure %d: breaker should still be closed", i+1)
		}
		b.failure(now)
	}

	if b.allow(now.Add(time.Second)) {
		t.Fatal("breaker should be open during the cooldown")
	}
}

func TestBreakerAdmitsSingleProbeAfterCooldown(t *testing.T) {
	b := newBreaker()
	now := time.Unix(0, 0)

	for i := 0; i < breakerFailureThreshold; i++ {
		b.failure(now)
	}

	later := now.Add(breakerInitialCooldown + time.Second)
	if !b.allow(later) {
		t.Fatal("one probe should be admitted after the cooldown")
	}
	if b.allow(later) {
		t.Fatal("only one probe may be in flight at a time")
	}
}

func TestBreakerSuccessCloses(t *testing.T) {
	b := newBreaker()
	now := time.Unix(0, 0)

	for i := 0; i < breakerFailureThreshold; i++ {
		b.failure(now)
	}
	later := now.Add(breakerInitialCooldown + time.Second)
	if !b.allow(later) {
		t.Fatal("probe should be admitted")
	}
	b.success()

	if !b.allow(later) {
		t.Fatal("breaker should be closed after a successful probe")
	}
}

func TestBreakerBackoffDoubles(t *testing.T) {
	b := newBreaker()
	now := time.Unix(0, 0)

	for i := 0; i < breakerFailureThreshold; i++ {
		b.failure(now)
	}

	first := now.Add(breakerInitialCooldown + time.Second)
	if !b.allow(first) {
		t.Fatal("probe should be admitted")
	}
	b.failure(first) // failed probe reopens with a doubled cooldown

	if b.allow(first.Add(breakerInitialCooldown)) {
		t.Fatal("cooldown should have doubled, so the breaker stays open")
	}
	if !b.allow(first.Add(2*breakerInitialCooldown + time.Second)) {
		t.Fatal("probe should be admitted once the doubled cooldown elapsed")
	}
}
