//go:build linux && !android && dppass_v2fly_fixture

package bridge

import (
	"bytes"
	"context"
	"errors"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
)

// Exercise the actual TUN dispatcher contract with real TLS/VMess peers.
// No host network changes: feed the tagged DispatchLink directly instead
// of opening a privileged OS interface. The server counts delivered packets.
func checkRealTunAdmission(t *testing.T, ctx context.Context, p *realWorkerProtector, worker protectedGeneration, payload []byte, baseline bool, server, tcp, udp xnet.Destination) {
	t.Helper()
	raw := fixtureXrayConfig(tunIn, server)
	var companion coreCompanion
	if !baseline {
		raw = bytes.Replace(cfg(tunIn), []byte(`"protocol": "freedom"`), []byte(`"protocol": "blackhole"`), 1)
		companion = &workerCoreCompanion{worker: worker, startup: ctx, payload: payload, gate: workerProtectionGate{p: p}}
		defer func() {
			companion.retire()
			if err := companion.stop(); err != nil {
				t.Error(err)
			}
		}()
	}
	cfg, tun, err := build(raw)
	if err != nil {
		t.Fatal(err)
	}
	scope := serviceAdmissionScope(cfg, tun, !baseline)
	if scope != "tun" {
		t.Fatal("missing TUN scope")
	}
	cfg.Inbound = nil
	var inst *core.Instance
	mu.Lock()
	if baseline {
		inst, err = core.New(withConnTracking(cfg))
	} else {
		inst, err = companion.newCore(cfg)
	}
	mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	armSockets(p)
	defer disarmSockets()
	defer func() {
		if err := inst.Close(); err != nil {
			t.Error(err)
		}
	}()
	const block = "\n-\t127.0.0.1/32,::1/128\ttcp,udp\t-"
	if err := installInitialAdmission(inst, scope, []byte("v1\t0\t1\ttun"+block)); err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	d := inst.GetFeature(routing.DispatcherType()).(routing.Dispatcher)
	h3 := newH3PayloadTarget(t, server.Address.IP())
	h3Dest := h3.destination()
	denied := func() {
		for _, dest := range []xnet.Destination{tcp, udp, h3Dest} {
			if err := d.DispatchLink(serviceContext("tun-in"), dest, servicePipe()); !errors.Is(err, errServiceAdmission) {
				t.Fatalf("TUN block missing: %v %v", dest, err)
			}
		}
	}
	denied()
	if err := updateServiceAdmission(inst, companion, []byte("v1\t1\t2\ttun")); err != nil {
		t.Fatal(err)
	}
	calls := p.calls.Load()
	h3.check(t, d, h3Dest)
	if p.calls.Load() <= calls {
		t.Fatal("no protected connection for HTTP/3")
	}
	checkTaggedEcho(t, d, tcp)
	checkTaggedEcho(t, d, udp)
	if err := updateServiceAdmission(inst, companion, []byte("v1\t2\t3\ttun"+block)); err != nil {
		t.Fatal(err)
	}
	denied()
	if !baseline {
		checkRealWorkerPeers(t, d, udp, 3, func(raw string) error { return updateServiceAdmission(inst, companion, []byte(raw)) })
	}
	t.Logf("TUN dispatcher TCP/UDP block, echo, block passed; V2Fly worker active: %t", !baseline)
}
