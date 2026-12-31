package netinfo

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type fakeSelector struct {
	mu  sync.Mutex
	sel Selection
	err error
}

func (f *fakeSelector) selectFn() (Selection, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sel, f.err
}

func (f *fakeSelector) set(sel Selection) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sel = sel
}

func selection(ifIndex int, addr string) Selection {
	return Selection{
		IfIndex: ifIndex,
		Name:    "Ethernet",
		Addr:    netip.MustParseAddr(addr),
		Prefix:  netip.MustParsePrefix(addr + "/24"),
	}
}

func TestWatchEmitsFirstThenOnlyChanges(t *testing.T) {
	f := &fakeSelector{sel: selection(9, "192.168.1.4")}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch := watch(ctx, 10*time.Millisecond, f.selectFn)

	select {
	case got := <-ch:
		if got.Addr.String() != "192.168.1.4" {
			t.Fatalf("first emission = %s", got.Addr)
		}
	case <-time.After(time.Second):
		t.Fatal("no initial emission")
	}

	// Unchanged polls must not emit.
	select {
	case got := <-ch:
		t.Fatalf("unexpected emission while unchanged: %v", got)
	case <-time.After(60 * time.Millisecond):
	}

	f.set(selection(9, "192.168.1.5"))
	select {
	case got := <-ch:
		if got.Addr.String() != "192.168.1.5" {
			t.Fatalf("change emission = %s, want 192.168.1.5", got.Addr)
		}
	case <-time.After(time.Second):
		t.Fatal("address change was not reported")
	}
}

func TestWatchSurvivesSelectorErrors(t *testing.T) {
	f := &fakeSelector{err: ErrNoSuitableInterface}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch := watch(ctx, 10*time.Millisecond, f.selectFn)

	// Errors must not emit or stop the watcher.
	select {
	case got := <-ch:
		t.Fatalf("unexpected emission: %v", got)
	case <-time.After(40 * time.Millisecond):
	}

	f.mu.Lock()
	f.err = nil
	f.sel = selection(9, "192.168.1.4")
	f.mu.Unlock()

	select {
	case got := <-ch:
		if got.Addr.String() != "192.168.1.4" {
			t.Fatalf("recovered emission = %s", got.Addr)
		}
	case <-time.After(time.Second):
		t.Fatal("watcher did not recover from an error")
	}
}

func TestWatchClosesOnCancel(t *testing.T) {
	f := &fakeSelector{sel: selection(9, "192.168.1.4")}

	ctx, cancel := context.WithCancel(context.Background())
	ch := watch(ctx, 5*time.Millisecond, f.selectFn)

	<-ch // initial
	cancel()

	deadline := time.After(2 * time.Second)
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("watch channel was not closed after cancellation")
		}
	}
}
