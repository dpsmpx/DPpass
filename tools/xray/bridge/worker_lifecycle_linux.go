//go:build linux

package bridge

import (
	"context"
	"sync"
	"time"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
	"github.com/xtls/xray-core/core"
)

type protectedGeneration interface {
	Start(context.Context, context.Context, []byte, func(int) bool) (*workerproc.ParentMux, error)
	Stop(context.Context) error
	Running() bool
}

var _ protectedGeneration = (*workerproc.ProtectedWorkerSession)(nil)

// A retirement gate serializes disabling protection with an in-flight
// callback. After retirement even a worker awaiting Wait cannot ask the
// platform to protect another socket.
type workerProtectionGate struct {
	mu sync.RWMutex
	p Protector
}

func (g *workerProtectionGate) protect(fd int) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.p != nil && g.p.Protect(fd)
}

func (g *workerProtectionGate) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.p = nil
}

type workerCoreCompanion struct {
	worker protectedGeneration
	startup context.Context
	payload []byte
	lifetime context.Context
	cancel context.CancelFunc
	gate workerProtectionGate
}

func (w *workerCoreCompanion) newCore(cfg *core.Config) (*core.Instance, error) {
	// Reject an incompatible placeholder before launching any process.
	if _, err := workerInstanceConfig(cfg); err != nil {
		return nil, err
	}
	w.lifetime, w.cancel = context.WithCancel(context.Background())
	mux, err := w.worker.Start(w.startup, w.lifetime, w.payload, w.gate.protect)
	if err != nil {
		return nil, err
	}
	if w.startup.Err() != nil {
		return nil, w.startup.Err()
	}
	inst, err := newWorkerCore(w.lifetime, cfg, mux)
	if err == nil && w.startup.Err() != nil {
		return inst, w.startup.Err()
	}
	return inst, err
}

func (w *workerCoreCompanion) retire() {
	w.gate.close()
	if w.cancel != nil {
		w.cancel()
	}
}

func (w *workerCoreCompanion) stop() error {
	// ProtectedWorkerSession applies its own bounded stop deadline.
	return w.worker.Stop(context.Background())
}

func (w *workerCoreCompanion) running() bool {
	return w.lifetime != nil && w.lifetime.Err() == nil && w.worker.Running()
}

// startWorkerCore is a Go-only internal platform entry point. The worker
// must come from a trusted launcher; binary identity verification and
// IR compilation remain prerequisites before wiring JNI. A nil protector
// is never allowed, even on a NoTun test connection.
func startWorkerCore(ctx context.Context, config []byte, tun Tun, p Protector, worker protectedGeneration, payload []byte) error {
	return startWorkerWithPolicy(ctx, config, tun, p, worker, payload, nil)
}

func startWorkerWithPolicy(ctx context.Context, config []byte, tun Tun, p Protector, worker protectedGeneration, payload, initial []byte) error {
	if ctx == nil || ctx.Err() != nil || p == nil || worker == nil || len(payload) == 0 {
		return fail(KindContract, "worker: invalid explicit start parameters")
	}
	c := &workerCoreCompanion{
		worker: worker, startup: ctx, payload: append([]byte(nil), payload...),
		gate: workerProtectionGate{p: p},
	}
	defer func() {
		clear(c.payload)
		c.payload = nil
		c.startup = nil
	}()
	return startCoreWithAdmission(config, tun, p, c, initial)
}

// StartVerifiedWorker is an explicit platform-only JNI boundary. The
// digest must be obtained from a trusted release manifest; neither
// path nor digest can be read from a subscription. No fallback.
func StartVerifiedWorker(config, payload []byte, executable string, digest []byte, tun Tun, p Protector) error {
	return startVerifiedWorker(config, payload, executable, digest, tun, p, nil)
}

// StartVerifiedWorkerWithServiceAdmission requires an initial TUN policy.
// No retry through the legacy worker entry point is allowed.
func StartVerifiedWorkerWithServiceAdmission(config, payload []byte, executable string, digest []byte, tun Tun, p Protector, initial []byte) error {
	if len(initial) == 0 || len(initial) > maxServiceAdmissionBytes {
		return fail(KindConfig, "worker: invalid initial policy size")
	}
	return startVerifiedWorker(config, payload, executable, digest, tun, p, initial)
}

func startVerifiedWorker(config, payload []byte, executable string, digest []byte, tun Tun, p Protector, initial []byte) error {
	if p == nil || len(payload) == 0 || len(payload) > 256*1024 || len(config) == 0 || len(config) > 4*1024*1024 {
		return fail(KindContract, "worker: invalid start parameters")
	}
	worker, err := workerproc.NewVerifiedWorkerSession(executable, digest)
	if err != nil {
		return fail(KindContract, "worker: invalid artifact identity")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	return startWorkerWithPolicy(ctx, config, tun, p, worker, payload, initial)
}
