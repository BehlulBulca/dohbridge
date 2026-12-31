package netinfo

import (
	"context"
	"time"
)

// Watch reports the selected LAN address until ctx is cancelled.
//
// The first selection is emitted immediately; later emissions happen only when
// the interface index or address changes, so callers can react to a DHCP lease
// change without polling themselves.
func Watch(ctx context.Context, interval time.Duration) <-chan Selection {
	return watch(ctx, interval, Select)
}

type selector func() (Selection, error)

func watch(ctx context.Context, interval time.Duration, selectFn selector) <-chan Selection {
	out := make(chan Selection, 1)

	go func() {
		defer close(out)

		var last Selection
		haveLast := false

		emit := func(sel Selection) bool {
			select {
			case out <- sel:
				return true
			case <-ctx.Done():
				return false
			}
		}

		poll := func() bool {
			sel, err := selectFn()
			if err != nil {
				// Transient failure (for example while the adapter resets):
				// keep watching rather than giving up.
				return true
			}
			if haveLast && sel.IfIndex == last.IfIndex && sel.Addr == last.Addr {
				return true
			}
			last = sel
			haveLast = true
			return emit(sel)
		}

		if !poll() {
			return
		}

		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !poll() {
					return
				}
			}
		}
	}()

	return out
}
