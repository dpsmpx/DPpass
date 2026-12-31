//go:build linux && !android && dppass_tun_fixture

package bridge

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Интерфейс и маршруты создаёт run.py --tun в отдельном сетевом
// пространстве. Платформа хранит исходный fd до конца всех сеансов.
func TestTunSessionUDP(t *testing.T) {
	if want := os.Getenv("DPPASS_TEST_XRAY_VERSION"); want != Version() {
		t.Fatalf("версия Xray %s, ожидалась %s", Version(), want)
	}
	const name = "dp-test0"
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		t.Fatal(err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		t.Fatal(err)
	}
	t.Run("IPv4", func(t *testing.T) {
		checkTunUDP(t, fd, "udp4", "192.0.2.1", "192.0.2.2", "127.0.0.1", "192.0.2.2/32")
	})
	t.Run("IPv6", func(t *testing.T) {
		checkTunUDP(t, fd, "udp6", "2001:db8::1", "2001:db8::2", "::1", "2001:db8::2/128")
	})
}

func checkTunUDP(t *testing.T, fd int, network, local, remote, loopback, prefix string) {
	setup(t)
	peer, err := net.ListenUDP(network, &net.UDPAddr{IP: net.ParseIP(loopback)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	target := &net.UDPAddr{IP: net.ParseIP(remote), Port: peer.LocalAddr().(*net.UDPAddr).Port}
	client, err := net.DialUDP(network, nil, target)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if !client.LocalAddr().(*net.UDPAddr).IP.Equal(net.ParseIP(local)) {
		t.Fatal("системный сокет не выбрал адрес TUN")
	}
	config := cfg(`{"tag":"tun-in","protocol":"tun","settings":{"name":"dp-test0","mtu":1500}}`)
	config = bytes.Replace(config, []byte(`"protocol": "freedom"`),
		[]byte(fmt.Sprintf(`"protocol":"freedom","settings":{"redirect":%q}`, peer.LocalAddr().String())), 1)
	for generation := 1; generation <= 2; generation++ {
		p := &recorder{allow: true, fds: make(chan int, 8)}
		if err := StartWithServiceAdmission(config, Tun{FD: fd, MTU: 1500}, p, []byte("v1\t0\t1\ttun")); err != nil {
			t.Fatal(err)
		}
		if !Running() {
			t.Fatal("ядро не запущено")
		}
		send := func(data []byte) *net.UDPAddr {
			t.Helper()
			if _, err := client.Write(data); err != nil {
				t.Fatal(err)
			}
			message, from := readStopPacket(t, peer)
			if !bytes.Equal(message, data) || !from.IP.IsLoopback() {
				t.Fatalf("неверная датаграмма на выходе, адрес %v", from)
			}
			return from
		}
		payload := []byte(fmt.Sprintf("tun-echo-%d", generation))
		source := send(payload)
		select {
		case socket := <-p.fds:
			addr, err := unix.Getsockname(socket)
			if err != nil {
				t.Fatal(err)
			}
			var port int
			switch a := addr.(type) {
			case *unix.SockaddrInet4:
				port = a.Port
			case *unix.SockaddrInet6:
				port = a.Port
			}
			if port != source.Port {
				t.Fatal("защитнику передан другой выходной сокет")
			}
		default:
			t.Fatal("выходной сокет не передан защитнику")
		}
		if _, err := peer.WriteToUDP(payload, source); err != nil {
			t.Fatal(err)
		}
		reply, from := readStopPacket(t, client)
		if !bytes.Equal(reply, payload) || from.String() != target.String() {
			t.Fatalf("неверный ответ через TUN от %v", from)
		}
		pending := send([]byte("pending"))
		if generation == 2 {
			policy := fmt.Sprintf("v1\t1\t2\ttun\n-\t%s\tudp\t%d", prefix, target.Port)
			if err := SetServiceAdmission([]byte(policy)); err != nil {
				t.Fatal(err)
			}
			if _, err := client.Write([]byte("blocked")); err != nil {
				t.Fatal(err)
			}
			expectTunSilence(t, peer)
			if !Running() {
				t.Fatal("отзыв допуска остановил ядро")
			}
		}
		if err := Stop(); err != nil {
			t.Fatal(err)
		}
		if got, ok := tunName(fd); !ok || got != "dp-test0" || Occupied() {
			t.Fatalf("после Stop имя TUN %q, мост занят %v", got, Occupied())
		}
		rebound, err := net.ListenUDP(network, pending)
		if err != nil {
			t.Fatalf("после Stop выходной порт занят: %v", err)
		}
		rebound.Close()
		if _, err := peer.WriteToUDP([]byte("late"), pending); err != nil {
			t.Fatal(err)
		}
		expectTunSilence(t, client)
	}
}

func expectTunSilence(t *testing.T, conn *net.UDPConn) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(make([]byte, 64)); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("ожидался тайм-аут UDP: n=%d err=%v", n, err)
	}
}
