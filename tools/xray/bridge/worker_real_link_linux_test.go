//go:build linux && !android && dppass_v2fly_fixture

package bridge

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

// Общий стенд для двух версий Xray. Меняется только тип канала ядра.
type workerLinkDispatcher interface {
	DispatchLink(context.Context, xnet.Destination, *proxyLink) error
}

func fixturePort(t *testing.T, name string) xnet.Port {
	t.Helper()
	p, err := strconv.ParseUint(os.Getenv(name), 10, 16)
	if err != nil || p == 0 {
		t.Fatal("invalid fixture port", name)
	}
	return xnet.Port(p)
}

func exchangeWorkerPayload(t *testing.T, ctx context.Context, inst *core.Instance, target xnet.Destination, data []byte) ([]byte, error) {
	t.Helper()
	flow, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	conn, err := core.Dial(flow, inst, target)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(flow, func() { _ = conn.Close() })
	defer stop()
	n, err := conn.Write(data)
	if err != nil {
		return nil, err
	}
	if n != len(data) {
		return nil, io.ErrShortWrite
	}
	out := make([]byte, len(data))
	n, err = io.ReadFull(conn, out)
	return out[:n], err
}

func checkTaggedEcho(t *testing.T, d workerLinkDispatcher, dest xnet.Destination) {
	t.Helper()
	ctx, cancel := context.WithTimeout(serviceContext("tun-in"), 4*time.Second)
	defer cancel()
	in, send := serviceTestPipe(4096)
	recv, out := serviceTestPipe(4096)
	packet := buf.New()
	copy(packet.Extend(1028), bytes.Repeat([]byte{0x19}, 1028))
	if dest.Network == xnet.Network_UDP {
		packet.UDP = &dest
	}
	if err := send.WriteMultiBuffer(buf.MultiBuffer{packet}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- d.DispatchLink(ctx, dest, &proxyLink{Reader: in, Writer: out}) }()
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
func checkRealWorkerPeers(t *testing.T, d workerLinkDispatcher, first xnet.Destination, revision int, update func(string) error) {
	t.Helper()
	second := xnet.UDPDestination(first.Address, fixturePort(t, "DPPASS_FIXTURE_OTHER_PORT"))
	opposite, firstCIDR := xnet.LocalHostIP, "::1/128"
	if first.Address.Family().IsIPv4() {
		opposite, firstCIDR = xnet.ParseAddress("::1"), "127.0.0.1/32"
	}
	mixed := xnet.UDPDestination(opposite, first.Port)
	if err := update(fmt.Sprintf("v1\t%d\t%d\ttun", revision, revision+1)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(serviceContext("tun-in"), 5*time.Second)
	defer cancel()
	in, send := serviceTestPipe(4096)
	recv, out := serviceTestPipe(4096)
	done := make(chan error, 1)
	go func() {
		done <- d.DispatchLink(ctx, first, &proxyLink{Reader: &buf.TimeoutWrapperReader{Reader: in}, Writer: out})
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
	if err := update(fmt.Sprintf("v1\t%d\t%d\ttun\n-\t%s\tudp\t%d", revision+1, revision+2, firstCIDR, first.Port)); err != nil {
		t.Fatal(err)
	}
	exchange(buf.MultiBuffer{servicePacket(&first, 3), servicePacket(&second, 4)}, replies{second: {4 ^ 0x37}})
	exchange(buf.MultiBuffer{servicePacket(&mixed, 7)}, replies{mixed: {7 ^ 0x24}})
	if err := update(fmt.Sprintf("v1\t%d\t%d\ttun", revision+2, revision+3)); err != nil {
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
