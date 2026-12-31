//go:build linux || windows

package bridge

import "sync"

// CallbackGate protects one native owner's foreign callback lifetime.
// Its zero value admits calls. Retirement is permanent and waits for
// all admitted callbacks before the owner can release foreign resources.
// Callbacks must not reenter retirement.
type CallbackGate struct {
	mu sync.RWMutex
	retired bool
}

// Invoke admits a callback only while this exact owner is live.
func (g *CallbackGate) Invoke(call func() bool) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return !g.retired && call != nil && call()
}

// Retire denies new callbacks and drains those already admitted.
func (g *CallbackGate) Retire() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.retired = true
}
