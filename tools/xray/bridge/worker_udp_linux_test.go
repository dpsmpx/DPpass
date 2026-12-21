//go:build linux

package bridge

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

func workerUDPFixture(t *testing.T, handler workerproc.WorkerHandler, policy string, extra ...string) (*trackingDispatcher, context.CancelFunc) {
	t.Helper()
	return workerUDPFixtureFor(t, handler, 4*time.Second, policy, extra...)
}

func workerUDPFixtureFor(t *testing.T, handler workerproc.WorkerHandler, lifetime time.Duration, policy string, extra ...string) (*trackingDispatcher, context.CancelFunc) {
	t.Helper()
	setup(t)
	h, ctx := workerOutboundFixtureFor(t, handler, lifetime)
	config, tun, err := build(bytes.Replace(cfg(tunIn, extra...), []byte(`"protocol": "freedom"`), []byte(`"protocol": "blackhole"`), 1))
	if err != nil {
		t.Fatal(err)
	}
	scope := serviceAdmissionScope(config, tun, true)
	config.Inbound = nil
	ctx, retire := context.WithCancel(ctx)
	t.Cleanup(retire)
	inst, err := newWorkerCore(ctx, config, h.mux)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := inst.Close(); err != nil {
			t.Error(err)
		}
	})
	if policy != "" {
		if err := installInitialAdmission(inst, scope, []byte(policy)); err != nil {
			t.Fatal(err)
		}
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	return inst.GetFeature(routing.DispatcherType()).(*trackingDispatcher), retire
}

func openWorkerUDPSocket(t *testing.T, d *trackingDispatcher, dest xnet.Destination) (*pipe.Writer, *pipe.Reader, <-chan error) {
	t.Helper()
	in, send := pipe.New(pipe.WithSizeLimit(64 * 1024))
	recv, out := pipe.New(pipe.WithSizeLimit(64 * 1024))
	ctx, cancel := context.WithCancel(serviceContext("tun-in"))
	t.Cleanup(cancel)
	ctx = session.ContextWithContent(ctx, &session.Content{Attributes: map[string]string{"fixture": "yes"}})
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{}})
	ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{To: dest})
	done := make(chan error, 1)
	go func() {
		done <- d.DispatchLink(ctx, dest, &transport.Link{Reader: &buf.TimeoutWrapperReader{Reader: in}, Writer: out})
	}()
	return send, recv, done
}

func workerUDPReply(t *testing.T, recv *pipe.Reader, want map[byte]xnet.Destination) {
	t.Helper()
	for len(want) > 0 {
		mb, err := recv.ReadMultiBufferTimeout(time.Second)
		if err != nil {
			t.Fatalf("missing UDP replies for %v: %v", want, err)
		}
		for _, b := range mb {
			if b.Len() != 1 || b.UDP == nil || *b.UDP != want[b.Byte(0)] {
				t.Fatal("unexpected reply or wrong peer")
			}
			delete(want, b.Byte(0))
		}
		buf.ReleaseMulti(mb)
	}
}

func workerUDPStopped(t *testing.T, d *trackingDispatcher, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("worker retirement left TUN reader blocked")
	}
	if len(d.workerUDP.sockets) != 0 || len(d.workerUDP.peers) != 0 {
		t.Fatal("worker slots not reclaimed")
	}
}

func TestWorkerOutboundTunUDPRoutesAndTracksEachPeer(t *testing.T) {
	opened := make(chan netip.AddrPort, 16)
	d, retire := workerUDPFixture(t, func(f *workerproc.WorkerFlow) { opened <- f.Endpoint(); workerEcho(f) }, "",
		`"routing":{"rules":[{"ip":["192.0.2.0/24"],"outboundTag":"block"}]}`)
	SetConnTracking(true)
	defer SetConnTracking(false)
	a := xnet.UDPDestination(xnet.ParseAddress("203.0.113.1"), 53)
	b := xnet.UDPDestination(xnet.ParseAddress("2001:db8::1"), 53)
	deny := xnet.UDPDestination(xnet.ParseAddress("192.0.2.1"), 53)
	bad := xnet.UDPDestination(xnet.DomainAddress("example.test"), 53)
	wrong := xnet.TCPDestination(a.Address, 53)
	oversize := buf.New()
	oversize.Extend(workerproc.V2FlyMaxUDPData + 1)
	oversize.UDP = &a
	send, recv, done := openWorkerUDPSocket(t, d, a)
	if err := send.WriteMultiBuffer(buf.MultiBuffer{
		servicePacket(&a, 1), servicePacket(&deny, 2), servicePacket(&b, 3), servicePacket(&bad, 4),
		servicePacket(&wrong, 5), oversize, servicePacket(nil, 6),
	}); err != nil {
		t.Fatal(err)
	}
	workerUDPReply(t, recv, map[byte]xnet.Destination{1: a, 3: b, 6: a})
	retire()
	workerUDPStopped(t, d, done)
	if len(opened) != 2 {
		t.Fatalf("unexpected association count: %d", len(opened))
	}
	want := map[netip.AddrPort]bool{netip.MustParseAddrPort("203.0.113.1:53"): true, netip.MustParseAddrPort("[2001:db8::1]:53"): true}
	for i := 0; i < 2; i++ {
		delete(want, <-opened)
	}
	if len(want) != 0 {
		t.Fatal("worker received a different target")
	}
	lines, ok, skipped := ConnSnapshot()
	if !ok || skipped != 0 || len(lines) != 3 {
		t.Fatalf("wrong tracked peer count: %d", len(lines))
	}
	routes := map[string]string{}
	for _, line := range lines {
		fields := strings.Split(line, "\t")
		routes[fields[4]] = fields[7]
	}
	if routes[a.NetAddr()] != "proxy" || routes[b.NetAddr()] != "proxy" || routes[deny.NetAddr()] != "block" {
		t.Fatal("wrong per-peer routing", routes)
	}
}

func TestWorkerOutboundTunUDPRevocationLeavesOtherPeerLive(t *testing.T) {
	d, retire := workerUDPFixture(t, workerEcho, "v1\t0\t1\ttun")
	a := xnet.UDPDestination(xnet.LocalHostIP, 443)
	b := xnet.UDPDestination(xnet.LocalHostIP, 53)
	send, recv, done := openWorkerUDPSocket(t, d, a)
	for i := 1; i <= 8; i++ {
		mb := buf.MultiBuffer{servicePacket(&a, 1), servicePacket(&b, 2)}
		if err := send.WriteMultiBuffer(mb); err != nil {
			t.Fatal(err)
		}
		want := map[byte]xnet.Destination{2: b}
		if i%2 == 1 {
			want[1] = a
		}
		workerUDPReply(t, recv, want)
		policy := fmt.Sprintf("v1\t%d\t%d\ttun", i, i+1)
		if i%2 == 1 {
			policy += "\n-\t127.0.0.1/32\tudp\t443"
		}
		if err := d.admission.replace([]byte(policy)); err != nil {
			t.Fatal(err)
		}
	}
	retire()
	workerUDPStopped(t, d, done)
}

func TestWorkerOutboundTunUDPBoundedPeerQueues(t *testing.T) {
	stalled := make(chan struct{})
	d, retire := workerUDPFixture(t, func(f *workerproc.WorkerFlow) {
		if f.Endpoint().Port() == 53 {
			workerEcho(f)
			return
		}
		if f.Endpoint().Port() == 1000 {
			close(stalled)
		}
		<-f.Context().Done()
	}, "")
	a := xnet.UDPDestination(xnet.LocalHostIP, 53)
	send, recv, done := openWorkerUDPSocket(t, d, a)
	if err := send.WriteMultiBuffer(buf.MultiBuffer{servicePacket(&a, 1)}); err != nil {
		t.Fatal(err)
	}
	workerUDPReply(t, recv, map[byte]xnet.Destination{1: a})
	var burst buf.MultiBuffer
	for i := 0; i < workerPeersPerSocket+3; i++ {
		dest := xnet.UDPDestination(xnet.LocalHostIP, xnet.Port(1000+i))
		burst = append(burst, servicePacket(&dest, 2))
		if i == 0 {
			for j := 0; j < workerPeerQueue+4; j++ {
				burst = append(burst, servicePacket(&dest, 3))
			}
		}
	}
	burst = append(burst, servicePacket(&a, 4))
	if err := send.WriteMultiBuffer(burst); err != nil {
		t.Fatal(err)
	}
	workerUDPReply(t, recv, map[byte]xnet.Destination{4: a})
	select {
	case <-stalled:
	case <-time.After(time.Second):
		t.Fatal("stalled peer not opened")
	}
	if n := len(d.workerUDP.peers); n != workerPeersPerSocket {
		t.Fatalf("peer limit: got %d", n)
	}
	retire()
	workerUDPStopped(t, d, done)
}

// No packet is pending when an idle source expires or its worker exits.
// In both cases the wrapped TUN reader must unblock without another write.
func TestWorkerOutboundTunUDPIdleAndWorkerExit(t *testing.T) {
	for _, event := range []string{"idle", "exit"} {
		t.Run(event, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				exited := make(chan struct{})
				d := &trackingDispatcher{workerUDP: newWorkerUDPRouter(context.Background(), exited)}
				defer d.workerUDP.cancel()
				_, _, done := openWorkerUDPSocket(t, d, xnet.UDPDestination(xnet.LocalHostIP, 53))
				synctest.Wait()
				time.Sleep(workerUDPIdle - time.Second)
				if len(d.workerUDP.sockets) != 1 {
					t.Fatal("socket released before timeout")
				}
				if event == "idle" {
					time.Sleep(time.Second)
				} else {
					close(exited)
				}
				synctest.Wait()
				if len(d.workerUDP.sockets) != 0 {
					t.Fatal("blocked TUN reader retained after", event)
				}
				workerUDPStopped(t, d, done)
			})
		})
	}
}

// Use the real dispatcher and IPC queues under a virtual clock. Only the
// remote echo service is simulated. Both families share one local socket.
func TestWorkerOutboundTunUDPPeerLifetime(t *testing.T) {
	for _, event := range []string{"idle", "late-reply", "late-request", "full", "exit"} {
		t.Run(event, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				opened := make(chan netip.AddrPort, workerPeersPerSocket+4)
				d, retire := workerUDPFixtureFor(t, func(f *workerproc.WorkerFlow) {
					opened <- f.Endpoint()
					workerEcho(f)
				}, 5*workerUDPIdle, "v1\t0\t1\ttun")
				defer retire()
				first := xnet.UDPDestination(xnet.LocalHostIP, 443)
				active := xnet.UDPDestination(xnet.ParseAddress("::1"), 443)
				send, recv, done := openWorkerUDPSocket(t, d, first)
				exchange := func(dest xnet.Destination, id byte) {
					t.Helper()
					if err := send.WriteMultiBuffer(buf.MultiBuffer{servicePacket(&dest, id)}); err != nil {
						t.Fatal(err)
					}
					workerUDPReply(t, recv, map[byte]xnet.Destination{id: dest})
					synctest.Wait()
				}
				exchange(first, 1)
				var old *workerUDPPeer
				for f := range d.admission.live {
					old = f.link.Writer.(*workerUDPPeer)
				}
				if old == nil {
					t.Fatal("missing initial UDP flow")
				}
				rejectLateReply := func() {
					t.Helper()
					if err := old.WriteMultiBuffer(buf.MultiBuffer{servicePacket(&first, 3)}); err == nil {
						t.Fatal("late UDP reply from expired association")
					}
				}
				if event == "exit" {
					exchange(active, 2)
					retire()
					workerUDPStopped(t, d, done)
					rejectLateReply()
					return
				}
				// Stop only the callback, simulating delayed scheduling.
				// The packet path must still enforce the deadline.
				if event != "idle" {
					old.socket.idle.Stop()
				}
				if event == "full" {
					for i := 1; i < workerPeersPerSocket; i++ {
						exchange(xnet.UDPDestination(first.Address, xnet.Port(1000+i)), byte(i+1))
					}
					time.Sleep(workerUDPIdle)
					exchange(active, 2)
					old.socket.expireIdle()
					synctest.Wait()
					if len(opened) != workerPeersPerSocket+1 || len(d.workerUDP.peers) != 1 {
						t.Fatal("stale peers occupied capacity")
					}
					rejectLateReply()
					retire()
					workerUDPStopped(t, d, done)
					return
				}
				exchange(active, 2)
				time.Sleep(workerUDPIdle - time.Second)
				exchange(active, 4)
				if len(opened) != 2 || len(d.workerUDP.peers) != 2 {
					t.Fatal("premature retirement or redial")
				}
				time.Sleep(time.Second)
				synctest.Wait()
				if event == "idle" && (len(d.workerUDP.peers) != 1 || len(d.workerUDP.sockets) != 1) {
					t.Fatal("idle peer not reclaimed independently")
				}
				if event == "late-reply" {
					rejectLateReply()
				}
				exchange(first, 5)
				rejectLateReply()
				if event != "idle" {
					old.socket.expireIdle()
				}
				exchange(first, 6)
				exchange(active, 7)
				if len(opened) != 3 || <-opened != netip.MustParseAddrPort("127.0.0.1:443") ||
					<-opened != netip.MustParseAddrPort("[::1]:443") || <-opened != netip.MustParseAddrPort("127.0.0.1:443") {
					t.Fatal("expected only the idle peer to reopen")
				}
				time.Sleep(workerUDPIdle)
				synctest.Wait()
				workerUDPStopped(t, d, done)
			})
		})
	}
}
