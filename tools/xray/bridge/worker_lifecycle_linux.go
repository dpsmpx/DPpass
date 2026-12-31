//go:build linux

package bridge

import (
	"context"
	"time"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
)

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
