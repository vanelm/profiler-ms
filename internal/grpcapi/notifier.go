package grpcapi

import (
	"sync"

	contextv1 "profiler/internal/shared/proto/context/v1"
)

// Notifier is a thread-safe pub/sub hub for context change events.
// Watchers subscribe via channels; producers call Publish.
type Notifier struct {
	mu   sync.RWMutex
	subs map[uint64]subscriber
	next uint64
}

type subscriber struct {
	ch   chan *contextv1.ContextChange
	macs map[string]bool // nil = all MACs
}

// NewNotifier creates a new notifier hub.
func NewNotifier() *Notifier {
	return &Notifier{subs: make(map[uint64]subscriber)}
}

// Subscribe registers a watcher. If macs is empty, all changes are received.
// Returns a channel and an unsubscribe function.
func (n *Notifier) Subscribe(macs []string) (<-chan *contextv1.ContextChange, func()) {
	ch := make(chan *contextv1.ContextChange, 64)

	var macSet map[string]bool
	if len(macs) > 0 {
		macSet = make(map[string]bool, len(macs))
		for _, m := range macs {
			macSet[m] = true
		}
	}

	n.mu.Lock()
	id := n.next
	n.next++
	n.subs[id] = subscriber{ch: ch, macs: macSet}
	n.mu.Unlock()

	return ch, func() {
		n.mu.Lock()
		delete(n.subs, id)
		n.mu.Unlock()
		// drain to prevent goroutine leak
		for range ch {
		}
	}
}

// Publish sends a context change to all matching subscribers.
// Non-blocking: drops the event for slow consumers.
func (n *Notifier) Publish(event *contextv1.ContextChange) {
	n.mu.RLock()
	defer n.mu.RUnlock()

	for _, sub := range n.subs {
		if sub.macs != nil && !sub.macs[event.Mac] {
			continue
		}
		select {
		case sub.ch <- event:
		default:
			logGRPC().Warn("dropping context change for slow subscriber", "mac", event.Mac)
		}
	}
}
