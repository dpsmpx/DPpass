//go:build linux

package bridge

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
)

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
	if len(activeTransport.Load().leases) != 0 {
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

// D-25: контроллер сообщает об отказе и делает сокет непригодным
// даже для вызывающего кода, который проигнорировал ошибку.
func TestTransportSessionProtectionRefusal(t *testing.T) {
	setup(t)
	if err := installHook(); err != nil {
		t.Fatal(err)
	}
	armSockets(denyAll{})
	t.Cleanup(disarmSockets)
	for _, kind := range []int{unix.SOCK_STREAM, unix.SOCK_DGRAM} {
		fd, err := unix.Socket(unix.AF_INET, kind|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		file := os.NewFile(uintptr(fd), "socket")
		defer file.Close()
		raw, err := file.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		if err := control("", "", raw); err == nil {
			t.Fatal("контроллер скрыл отказ защиты")
		}
		if err := raw.Control(func(fd uintptr) {
			addr, err := unix.Getsockname(int(fd))
			if _, ok := addr.(*unix.SockaddrUnix); err != nil || !ok {
				t.Errorf("после отказа защиты остался доступен IP-сокет: %v", err)
			}
		}); err != nil {
			t.Fatal(err)
		}
	}
}
