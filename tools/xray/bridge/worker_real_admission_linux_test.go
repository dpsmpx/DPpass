//go:build linux && !android && dppass_v2fly_fixture

package bridge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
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
		checkRealWorkerPeers(t, d, udp, func(raw string) error { return updateServiceAdmission(inst, companion, []byte(raw)) })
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

// Same source, three independent VMess associations and differently tagged
// responses. Verify both the actual server and the source delivered to TUN.
func checkRealWorkerPeers(t *testing.T, d routing.Dispatcher, first xnet.Destination, update func(string) error) {
	t.Helper()
	second := xnet.UDPDestination(first.Address, fixturePort(t, "DPPASS_FIXTURE_OTHER_PORT"))
	opposite, firstCIDR := xnet.LocalHostIP, "::1/128"
	if first.Address.Family().IsIPv4() {
		opposite, firstCIDR = xnet.ParseAddress("::1"), "127.0.0.1/32"
	}
	mixed := xnet.UDPDestination(opposite, first.Port)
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
	type replies map[xnet.Destination][]byte
	exchange := func(request buf.MultiBuffer, pending replies) {
		t.Helper()
		if err := send.WriteMultiBuffer(request); err != nil {
			t.Fatal(err)
		}
		for len(pending) > 0 {
			mb, err := recv.ReadMultiBufferTimeout(2 * time.Second)
			defer buf.ReleaseMulti(mb)
			if err != nil || len(mb) == 0 {
				t.Fatalf("missing %d UDP replies on shared TUN link: %v", len(pending), err)
			}
			for _, b := range mb {
				if b.UDP == nil {
					t.Fatal("missing peer address on shared TUN link")
				}
				if want, ok := pending[*b.UDP]; !ok || !bytes.Equal(b.Bytes(), want) {
					t.Fatalf("unexpected or repeated UDP reply from %v (%d bytes)", *b.UDP, b.Len())
				}
				delete(pending, *b.UDP)
			}
		}
	}
	// Three allowed datagrams in flight together. Replies can arrive
	// in any order. The oversized datagram must never reach the server.
	packet := func(peer *xnet.Destination, id byte, size int) *buf.Buffer {
		b := buf.New()
		b.UDP = peer
		copy(b.Extend(int32(size)), bytes.Repeat([]byte{id}, size))
		return b
	}
	exchange(buf.MultiBuffer{
		packet(&first, 0xee, workerproc.V2FlyMaxUDPData+1),
		servicePacket(&first, 1),
		packet(&second, 2, 1200),
		packet(&mixed, 6, workerproc.V2FlyMaxUDPData),
	}, replies{
		first:  {1 ^ 0x5a},
		second: bytes.Repeat([]byte{2 ^ 0x37}, 1200),
		mixed:  bytes.Repeat([]byte{6 ^ 0x24}, workerproc.V2FlyMaxUDPData),
	})
	if err := update(fmt.Sprintf("v1\t4\t5\ttun\n-\t%s\tudp\t%d", firstCIDR, first.Port)); err != nil {
		t.Fatal(err)
	}
	exchange(buf.MultiBuffer{servicePacket(&first, 3), servicePacket(&second, 4)}, replies{second: {4 ^ 0x37}})
	exchange(buf.MultiBuffer{servicePacket(&mixed, 7)}, replies{mixed: {7 ^ 0x24}})
	if err := update("v1\t5\t6\ttun"); err != nil {
		t.Fatal(err)
	}
	exchange(buf.MultiBuffer{servicePacket(nil, 5)}, replies{first: {5 ^ 0x5a}})
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shared TUN socket did not stop")
	}
	t.Log("V2Fly shared UDP socket: three peers, IPv4/IPv6 same port, selective block, recovery passed")
}
