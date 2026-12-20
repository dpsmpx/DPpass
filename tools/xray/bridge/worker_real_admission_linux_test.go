//go:build linux && !android && dppass_v2fly_fixture

package bridge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// Exercise the actual TUN dispatcher contract with real TLS/VMess peers.
// No host network changes: feed the tagged DispatchLink directly instead
// of opening a privileged OS interface. The server counts delivered packets.
func checkRealTunAdmission(t *testing.T, ctx context.Context, p Protector, worker protectedGeneration, payload []byte, baseline bool, server xnet.Port, targets ...xnet.Destination) {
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
	const block = "\n-\t127.0.0.1/32\ttcp,udp\t-"
	if err := installInitialAdmission(inst, scope, []byte("v1\t0\t1\ttun"+block)); err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	d := inst.GetFeature(routing.DispatcherType()).(routing.Dispatcher)
	denied := func() {
		for _, dest := range targets {
			if err := d.DispatchLink(serviceContext("tun-in"), dest, servicePipe()); !errors.Is(err, errServiceAdmission) {
				t.Fatalf("TUN block missing: %v %v", dest, err)
			}
		}
	}
	denied()
	if err := updateServiceAdmission(inst, companion, []byte("v1\t1\t2\ttun")); err != nil {
		t.Fatal(err)
	}
	for _, dest := range targets {
		checkTaggedEcho(t, d, dest)
	}
	if err := updateServiceAdmission(inst, companion, []byte("v1\t2\t3\ttun"+block)); err != nil {
		t.Fatal(err)
	}
	denied()
	if !baseline {
		checkRealWorkerPeers(t, d, targets[1], func(raw string) error { return updateServiceAdmission(inst, companion, []byte(raw)) })
	}
	t.Logf("TUN dispatcher TCP/UDP block, echo, block passed; V2Fly worker active: %t", !baseline)
}

func checkTaggedEcho(t *testing.T, d routing.Dispatcher, dest xnet.Destination) {
	t.Helper()
	ctx, cancel := context.WithTimeout(serviceContext("tun-in"), 4*time.Second)
	defer cancel()
	in, send := pipe.New(pipe.WithSizeLimit(4096))
	recv, out := pipe.New(pipe.WithSizeLimit(4096))
	packet := buf.New()
	copy(packet.Extend(1028), bytes.Repeat([]byte{0x19}, 1028))
	if dest.Network == xnet.Network_UDP {
		packet.UDP = &dest
	}
	if err := send.WriteMultiBuffer(buf.MultiBuffer{packet}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- d.DispatchLink(ctx, dest, &transport.Link{Reader: in, Writer: out}) }()
	var reply []byte
	for len(reply) < 1028 {
		mb, err := recv.ReadMultiBufferTimeout(4 * time.Second)
		for _, b := range mb {
			reply = append(reply, b.Bytes()...)
		}
		buf.ReleaseMulti(mb)
		if len(reply) < 1028 && err != nil {
			t.Fatalf("tagged echo %v: %v", dest, err)
		}
	}
	if !bytes.Equal(reply, bytes.Repeat([]byte{0x19 ^ 0x5a}, 1028)) {
		t.Fatal("unexpected tagged payload")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("tagged dispatch did not stop")
	}
}

// Same source, two independent VMess associations and differently tagged
// responses. Verify both the actual server and the source delivered to TUN.
func checkRealWorkerPeers(t *testing.T, d routing.Dispatcher, first xnet.Destination, update func(string) error) {
	t.Helper()
	second := xnet.UDPDestination(xnet.LocalHostIP, fixturePort(t, "DPPASS_FIXTURE_OTHER_PORT"))
	if err := update("v1\t3\t4\ttun"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(serviceContext("tun-in"), 5*time.Second)
	defer cancel()
	in, send := pipe.New(pipe.WithSizeLimit(4096))
	recv, out := pipe.New(pipe.WithSizeLimit(4096))
	done := make(chan error, 1)
	go func() {
		done <- d.DispatchLink(ctx, first, &transport.Link{Reader: &buf.TimeoutWrapperReader{Reader: in}, Writer: out})
	}()
	exchange := func(request buf.MultiBuffer, source xnet.Destination, answer byte) {
		t.Helper()
		if err := send.WriteMultiBuffer(request); err != nil {
			t.Fatal(err)
		}
		mb, err := recv.ReadMultiBufferTimeout(2 * time.Second)
		defer buf.ReleaseMulti(mb)
		if err != nil || len(mb) != 1 || mb[0].UDP == nil || *mb[0].UDP != source || !bytes.Equal(mb[0].Bytes(), []byte{answer}) {
			t.Fatalf("wrong UDP peer or payload on shared TUN link: %v", err)
		}
	}
	exchange(buf.MultiBuffer{servicePacket(&first, 1)}, first, 1^0x5a)
	exchange(buf.MultiBuffer{servicePacket(&second, 2)}, second, 2^0x37)
	if err := update(fmt.Sprintf("v1\t4\t5\ttun\n-\t127.0.0.1/32\tudp\t%d", first.Port)); err != nil {
		t.Fatal(err)
	}
	exchange(buf.MultiBuffer{servicePacket(&first, 3), servicePacket(&second, 4)}, second, 4^0x37)
	if err := update("v1\t5\t6\ttun"); err != nil {
		t.Fatal(err)
	}
	exchange(buf.MultiBuffer{servicePacket(nil, 5)}, first, 5^0x5a)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shared TUN socket did not stop")
	}
	t.Log("V2Fly shared UDP socket: two peers, selective block, recovery passed")
}
