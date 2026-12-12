//go:build linux || windows

package bridge

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCallbackGate(t *testing.T) {
	yes := func() bool { return true }
	t.Run("zero value admits", func(t *testing.T) {
		var g CallbackGate
		if !g.Invoke(yes) { t.Fatal("live callback refused") }
	})
	t.Run("negative result preserved", func(t *testing.T) {
		var g CallbackGate
		if g.Invoke(func() bool { return false }) { t.Fatal("refusal lost") }
	})
	t.Run("nil callback", func(t *testing.T) {
		var g CallbackGate
		if g.Invoke(nil) { t.Fatal("nil callback admitted") }
	})
	t.Run("retirement before first use", func(t *testing.T) {
		var g CallbackGate
		g.Retire()
		if g.Invoke(yes) { t.Fatal("retired owner admitted") }
	})
	t.Run("late callback never executes", func(t *testing.T) {
		var g CallbackGate
		g.Retire()
		if g.Invoke(func() bool { t.Fatal("late foreign call"); return true }) {
			t.Fatal("late success")
		}
	})
	t.Run("idempotent retirement", func(t *testing.T) {
		var g CallbackGate
		g.Retire()
		g.Retire()
		if g.Invoke(yes) { t.Fatal("owner resurrected") }
	})
	t.Run("replacement independent", func(t *testing.T) {
		var old, next CallbackGate
		old.Retire()
		if !next.Invoke(yes) || old.Invoke(yes) { t.Fatal("generation mixed") }
	})
	t.Run("drain before release", func(t *testing.T) {
		var g CallbackGate
		entered, proceed, finished, retired := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
		go func() {
			g.Invoke(func() bool { close(entered); <-proceed; return true })
			close(finished)
		}()
		<-entered
		go func() { g.Retire(); close(retired) }()
		// Once the writer is queued, a new reader cannot enter.
		deadline := time.After(5 * time.Second)
		for g.mu.TryRLock() {
			g.mu.RUnlock()
			select {
			case <-deadline:
				close(proceed)
				t.Fatal("retirement not scheduled")
			default:
			}
		}
		select {
		case <-retired:
			close(proceed)
			t.Fatal("released while callback active")
		default:
		}
		close(proceed)
		<-finished
		<-retired
		if g.Invoke(yes) { t.Fatal("callback after release") }
	})
	t.Run("concurrent retirees", func(t *testing.T) {
		var g CallbackGate
		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); g.Retire() }()
		}
		wg.Wait()
		if g.Invoke(yes) { t.Fatal("concurrent retirement lost") }
	})
	t.Run("concurrent stale calls", func(t *testing.T) {
		var g CallbackGate
		var calls atomic.Int32
		g.Retire()
		var wg sync.WaitGroup
		for i := 0; i < 32; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				g.Invoke(func() bool { calls.Add(1); return true })
			}()
		}
		wg.Wait()
		if calls.Load() != 0 { t.Fatal("foreign callback after retirement") }
	})
}
