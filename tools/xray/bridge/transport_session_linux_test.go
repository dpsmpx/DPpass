//go:build linux

package bridge

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

type testTransportDialer struct {
	internet.SystemDialer
	dial func(context.Context) (net.Conn, error)
}

func (d testTransportDialer) Dial(ctx context.Context, _ xnet.Address, _ xnet.Destination, _ *internet.SocketConfig) (net.Conn, error) {
	return d.dial(ctx)
}

func openTransportSession(t *testing.T) *internet.SocketConfig {
	t.Helper()
	if activeTransport.Load() != nil {
		t.Fatal("previous transport session still active")
	}
	id := transportSerial.Add(1)
	stream := &internet.StreamConfig{SocketSettings: &internet.SocketConfig{TcpKeepAliveIdle: 45}}
	if err := tagTransportSocket(stream, id); err != nil {
		t.Fatal(err)
	}
	if stream.SocketSettings.TcpKeepAliveIdle != 45 {
		t.Fatal("socket options lost")
	}
	if tagTransportSocket(stream, id) == nil {
		t.Fatal("owner overwritten")
	}
	activateTransportSession(id)
	t.Cleanup(func() {
		if err := retireTransportSession(); err != nil {
			t.Error(err)
		}
	})
	return stream.SocketSettings
}

func TestTransportSessionStartRollback(t *testing.T) {
	setup(t)
	// The core is constructed, but cannot be started without traffic counters.
	noStats := []byte(`{"log":{"loglevel":"none"},"outbounds":[{"tag":"proxy","protocol":"trojan",
        "settings":{"address":"127.0.0.1","port":443,"password":"test"},
        "streamSettings":{"network":"grpc","grpcSettings":{"serviceName":"payload"}}}]}`)
	before := transportSerial.Load()
	if err := Start(noStats, NoTun, nil); err == nil || kindOf(t, err) != KindConfig || transportSerial.Load() == before {
		t.Fatalf("expected rollback after configuring the transport, got %v", err)
	}
	if activeTransport.Load() != nil || Occupied() {
		t.Fatal("failed start left a transport session active")
	}
}

func TestTransportSessionRetiresSocketAndRejectsStaleDial(t *testing.T) {
	setup(t)
	old := openTransportSession(t)
	first, peer := tcpCopyPair(t)
	next, _ := tcpCopyPair(t)
	calls := 0
	d := transportDialer{testTransportDialer{dial: func(context.Context) (net.Conn, error) {
		calls++
		if calls == 1 {
			return first, nil
		}
		return next, nil
	}}}
	dial := func(opt *internet.SocketConfig) (net.Conn, error) {
		return d.Dial(context.Background(), nil, xnet.TCPDestination(xnet.LocalHostIP, 443), opt)
	}
	conn, err := dial(old)
	if err != nil {
		t.Fatal(err)
	}
	if err = retireTransportSession(); err != nil {
		t.Fatal(err)
	}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := peer.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("peer not closed: %v", err)
	}
	if _, err = conn.Write([]byte{1}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("retired TCP socket: %v", err)
	}
	if _, err := dial(old); !errors.Is(err, net.ErrClosed) {
		t.Fatal("reconnect after Stop", err)
	}
	fresh := openTransportSession(t)
	malformed := &internet.SocketConfig{}
	malformed.ProtoReflect().SetUnknown([]byte{0x08, 1})
	for _, opt := range []*internet.SocketConfig{old, malformed} {
		if _, err := dial(opt); !errors.Is(err, net.ErrClosed) {
			t.Fatal("stale reconnect reached next session", err)
		}
	}
	if calls != 1 {
		t.Fatal("stale dial reached system dialer")
	}
	conn, err = dial(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if err = conn.Close(); err != nil {
		t.Fatal(err)
	}
	if len(activeTransport.Load().sockets) != 0 {
		t.Fatal("closed connection retained")
	}
}

func TestTransportSessionCancelsPendingAndClosesLateSuccess(t *testing.T) {
	setup(t)
	opt := openTransportSession(t)
	out, _ := tcpCopyPair(t)
	started := make(chan struct{})
	d := transportDialer{testTransportDialer{dial: func(ctx context.Context) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		return out, nil
	}}}
	finished := make(chan error, 1)
	go func() {
		_, err := d.Dial(context.Background(), nil, xnet.TCPDestination(xnet.LocalHostIP, 443), opt)
		finished <- err
	}()
	<-started
	if err := retireTransportSession(); err != nil {
		t.Fatal(err)
	}
	if err := <-finished; !errors.Is(err, net.ErrClosed) {
		t.Fatal("late connection delivered", err)
	}
	if _, err := out.Write([]byte{1}); !errors.Is(err, net.ErrClosed) {
		t.Fatal("late socket still writable", err)
	}
}

func TestTransportSessionUnconfirmedDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		opt := openTransportSession(t)
		stalled := make(chan struct{})
		d := transportDialer{testTransportDialer{dial: func(ctx context.Context) (net.Conn, error) {
			<-stalled
			return nil, ctx.Err()
		}}}
		go func() { _, _ = d.Dial(context.Background(), nil, xnet.TCPDestination(xnet.LocalHostIP, 443), opt) }()
		synctest.Wait()
		if err := retireTransportSession(); err == nil {
			t.Fatal("unconfirmed dial reported stopped")
		}
		close(stalled)
	})
}

type blockedStream struct {
	net.Conn
	ctx          context.Context
	busy, closed atomic.Int32
}

func (s *blockedStream) Read(b []byte) (int, error) { return s.Write(b) }
func (s *blockedStream) Write([]byte) (int, error) {
	s.busy.Add(1)
	defer s.busy.Add(-1)
	<-s.ctx.Done()
	return 0, s.ctx.Err()
}
func (s *blockedStream) Close() error {
	s.closed.Add(1)
	if s.busy.Load() != 0 {
		return errors.New("concurrent CloseSend and I/O")
	}
	return nil
}

func TestGRPCStreamShutdownCancelsBothDirections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		raw := &blockedStream{ctx: ctx}
		stream := &grpcStream{Conn: raw, ctx: ctx, cancel: cancel}
		var wg sync.WaitGroup
		for _, op := range []func([]byte) (int, error){stream.Read, stream.Write} {
			wg.Go(func() {
				if _, err := op([]byte{1}); !errors.Is(err, context.Canceled) {
					t.Error(err)
				}
			})
		}
		synctest.Wait()
		if raw.busy.Load() != 2 {
			t.Fatal("read and write must run concurrently")
		}
		for range 4 {
			wg.Go(func() {
				if err := stream.Close(); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if raw.closed.Load() != 1 {
			t.Fatal("CloseSend must run once")
		}
		if _, err := stream.Write([]byte{1}); !errors.Is(err, net.ErrClosed) {
			t.Error("write after close", err)
		}
	})
}

// Retain the Go socket identity, not a file descriptor that can be reused.
func snapshotTransportSockets(t *testing.T, owner *transportSession, quic bool) []syscall.RawConn {
	t.Helper()
	owner.mu.Lock()
	defer owner.mu.Unlock()
	var sockets []syscall.RawConn
	for lease := range owner.sockets {
		conn := lease.socket
		wrapper, udp := conn.(*xnet.PacketConnWrapper)
		if udp != quic {
			t.Fatal("unexpected outer transport")
		}
		if udp {
			conn = wrapper.PacketConn
		}
		raw, err := conn.(syscall.Conn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		if raw.Control(func(uintptr) {}) == nil {
			sockets = append(sockets, raw)
		}
	}
	return sockets
}
