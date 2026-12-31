//go:build linux

package bridge

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

type workerLifecycleFixture struct {
	mux *workerproc.ParentMux
	life context.Context
	protect func(int) bool
	starts, stops int
	stopFailures int
	startErr error
}

func (w *workerLifecycleFixture) Start(ctx, life context.Context, payload []byte, protect func(int) bool) (*workerproc.ParentMux, error) {
	w.starts++
	w.life, w.protect = life, protect
	if ctx.Err() != nil || string(payload) != "test config" || !protect(42) {
		return nil, workerproc.ErrStart
	}
	if w.startErr != nil {
		return nil, w.startErr
	}
	return w.mux, nil
}

func (w *workerLifecycleFixture) Stop(context.Context) error {
	w.stops++
	if w.stopFailures > 0 {
		w.stopFailures--
		return workerproc.ErrStop
	}
	return w.mux.Close()
}

func (w *workerLifecycleFixture) Running() bool {
	if w.life == nil || w.life.Err() != nil {
		return false
	}
	select {
	case <-w.mux.Done():
		return false
	default:
		return true
	}
}

func workerPlaceholder() []byte {
	return []byte(strings.Replace(string(cfg("")), `"protocol": "freedom"`, `"protocol": "blackhole"`, 1))
}

func TestWorkerOutboundLifecycle(t *testing.T) {
	setup(t)
	for i := 0; i < 2; i++ {
		h, ctx := workerOutboundFixture(t, workerEcho)
		w := &workerLifecycleFixture{mux: h.mux}
		startup, cancelStart := context.WithCancel(ctx)
		err := startWorkerCore(startup, workerPlaceholder(), NoTun, allowAll{}, w, []byte("test config"))
		cancelStart()
		if err != nil || !Running() {
			t.Fatal("start failed or startup cancellation retired generation", err)
		}
		if err := Start(cfg(""), NoTun, nil); kindOf(t, err) != KindRunning {
			t.Fatal("ordinary Xray admitted while worker active", err)
		}
		if err := startWorkerCore(ctx, workerPlaceholder(), NoTun, allowAll{}, w, []byte("test config")); kindOf(t, err) != KindRunning || w.starts != 1 {
			t.Fatal("duplicate worker start", err)
		}
		flow, cancelFlow := context.WithTimeout(ctx, time.Second)
		mu.Lock()
		inst := current
		mu.Unlock()
		conn, err := core.Dial(flow, inst, xnet.TCPDestination(xnet.LocalHostIP, 9))
		if err != nil {
			cancelFlow()
			t.Fatal(err)
		}
		stop := context.AfterFunc(flow, func() { _ = conn.Close() })
		msg := []byte("owned generation")
		_, err = conn.Write(msg)
		reply := make([]byte, len(msg))
		if err == nil {
			_, err = io.ReadFull(conn, reply)
		}
		stop()
		_ = conn.Close()
		cancelFlow()
		if err != nil || !bytes.Equal(msg, reply) {
			t.Fatal("worker exchange failed", err)
		}
		_ = h.mux.Close()
		if Running() {
			t.Fatal("dead worker reported running")
		}
		if err := Start(cfg(""), NoTun, nil); kindOf(t, err) != KindRunning {
			t.Fatal("dead worker ownership released before Stop", err)
		}
		if err := Stop(); err != nil || Running() || w.stops != 1 || w.protect(42) || w.life.Err() == nil {
			t.Fatal("generation not retired", err)
		}
	}
	if err := Start(cfg(""), NoTun, nil); err != nil {
		t.Fatal("normal Xray start after worker stop", err)
	}
}

func TestWorkerOutboundLifecycleStopRetry(t *testing.T) {
	setup(t)
	h, ctx := workerOutboundFixture(t, workerEcho)
	w := &workerLifecycleFixture{mux: h.mux, stopFailures: 1}
	if err := startWorkerCore(ctx, workerPlaceholder(), NoTun, allowAll{}, w, []byte("test config")); err != nil {
		t.Fatal(err)
	}
	if err := Stop(); !errors.Is(err, workerproc.ErrStop) || Running() || w.protect(42) {
		t.Fatal("unconfirmed stop did not fail closed", err)
	}
	if err := Start(cfg(""), NoTun, nil); kindOf(t, err) != KindRunning {
		t.Fatal("replaced a worker before confirmed stop", err)
	}
	if full, err := Validate(cfg("")); err != nil || full {
		t.Fatal("constructed another core during retained ownership", full, err)
	}
	if err := SetAssetDir(t.TempDir()); kindOf(t, err) != KindRunning {
		t.Fatal("changed assets during retained ownership", err)
	}
	if err := Stop(); err != nil || w.stops != 2 {
		t.Fatal("retry did not release ownership", err)
	}
	if err := Start(cfg(""), NoTun, nil); err != nil {
		t.Fatal("restart blocked after confirmed stop", err)
	}
}

func TestWorkerOutboundLifecycleRollback(t *testing.T) {
	setup(t)
	h, ctx := workerOutboundFixture(t, workerEcho)
	w := &workerLifecycleFixture{mux: h.mux, startErr: workerproc.ErrStart, stopFailures: 1}
	if err := startWorkerCore(ctx, workerPlaceholder(), NoTun, nil, w, []byte("test config")); kindOf(t, err) != KindContract || w.starts != 0 {
		t.Fatal("missing protector accepted", err)
	}
	err := startWorkerCore(ctx, workerPlaceholder(), NoTun, allowAll{}, w, []byte("test config"))
	if !errors.Is(err, workerproc.ErrStart) || !errors.Is(err, workerproc.ErrStop) || w.protect(42) || Running() {
		t.Fatal("startup rollback lost error or protection gate", err)
	}
	if err := Start(cfg(""), NoTun, nil); kindOf(t, err) != KindRunning {
		t.Fatal("rollback released unconfirmed worker", err)
	}
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
	if err := Start(cfg(""), NoTun, nil); err != nil {
		t.Fatal("ordinary start after rollback retry", err)
	}
}

func TestWorkerOutboundRejectsTransportBeforeLaunch(t *testing.T) {
	setup(t)
	raw := []byte(strings.Replace(string(workerPlaceholder()), `"protocol": "blackhole"`,
		`"protocol":"blackhole","streamSettings":{"network":"ws","wsSettings":{"path":"/echo"}}`, 1))
	h, ctx := workerOutboundFixture(t, workerEcho)
	w := &workerLifecycleFixture{mux: h.mux}
	err := startWorkerCore(ctx, raw, NoTun, allowAll{}, w, []byte("test config"))
	if err == nil || kindOf(t, err) != KindConfig || w.starts != 0 || Occupied() {
		t.Fatal("процесс должен быть отклонён до запуска", err, w.starts)
	}
}
