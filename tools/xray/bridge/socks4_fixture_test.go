//go:build linux

package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

func socks4BridgeConfig(port int, remoteDNS bool) []byte {
	return []byte(fmt.Sprintf(`{
		"log":{"loglevel":"none"},"stats":{},
		"policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
		"outbounds":[{"tag":"proxy","protocol":"dppass:socks4","settings":{
			"address":"127.0.0.1","port":%d,"user_id":"test","remote_dns":%t
		}}]
	}`, port, remoteDNS))
}

type socks4Echo struct {
	address      string
	config       []byte
	target       xnet.Destination
	sizes        []int
	payloadBytes int64
	unsupported  []xnet.Destination
	accepted     *atomic.Int32
}

func serveSocks4Echo(t *testing.T, remoteDNS bool, path string) *socks4Echo {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var echo struct {
		Sizes        []int
		PayloadBytes int64
	}
	if err := json.Unmarshal(data, &echo); err != nil {
		t.Fatal(err)
	}
	if len(echo.Sizes) != 4 || echo.PayloadBytes != 3792 {
		t.Fatal("неполный сценарий SOCKS4")
	}
	want := append([]byte{4, 1, 0, 80, 192, 0, 2, 1}, []byte("test\x00")...)
	target := xnet.TCPDestination(xnet.ParseAddress("192.0.2.1"), 80)
	if remoteDNS {
		want = append([]byte{4, 1, 0, 80, 0, 0, 0, 1}, []byte("test\x00example.test\x00")...)
		target = xnet.TCPDestination(xnet.DomainAddress("example.test"), 80)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				req := make([]byte, len(want))
				if _, err := io.ReadFull(conn, req); err != nil || !bytes.Equal(req, want) {
					return
				}
				if _, err := conn.Write([]byte{0, 90, 0, 0, 0, 0, 0, 0}); err != nil {
					return
				}
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	t.Cleanup(func() { _ = listener.Close(); <-done })
	config := socks4BridgeConfig(listener.Addr().(*net.TCPAddr).Port, remoteDNS)
	unsupported := []xnet.Destination{
		xnet.UDPDestination(xnet.LocalHostIP, 80),
		xnet.TCPDestination(xnet.ParseAddress("2001:db8::1"), 80),
	}
	if !remoteDNS {
		unsupported = append(unsupported, xnet.TCPDestination(xnet.DomainAddress("example.test"), 80))
	}

	return &socks4Echo{
		address: listener.Addr().String(), config: config, target: target,
		sizes: echo.Sizes, payloadBytes: echo.PayloadBytes,
		unsupported: unsupported, accepted: &accepted,
	}
}

// В WriteAllBytes ядро прибавляет байты после Write. Эхо от loopback
// может вернуться раньше. Повторяем только чтение статистики сеанса.
func waitSocks4Traffic(t *testing.T, want int64, read func() (int64, int64)) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		up, down := read()
		if up == want && down == want {
			return
		}
		if up > want || down > want || !time.Now().Before(deadline) {
			t.Fatalf("трафик SOCKS4 %d / %d, ожидалось по %d байт", up, down, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func listenSocks4(t *testing.T) (*net.TCPListener, []byte) {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener, socks4BridgeConfig(listener.Addr().(*net.TCPAddr).Port, false)
}

// Оставляем оба конца открытыми до явного Stop. В первом случае
// клиент ждёт ответ на CONNECT, во втором уже передал полезный байт.
func openSocks4Stream(t *testing.T, listener *net.TCPListener, inst *core.Instance, connected bool) {
	t.Helper()
	target := xnet.TCPDestination(xnet.ParseAddress("192.0.2.1"), 80)
	conn, err := core.Dial(context.Background(), inst, target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Write([]byte{123}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	if err := listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	peer, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	if err := peer.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	want := []byte{4, 1, 0, 80, 192, 0, 2, 1, 't', 'e', 's', 't', 0}
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(peer, buf); err != nil || !bytes.Equal(buf, want) {
		t.Fatal("не получен CONNECT")
	}
	if connected {
		if _, err := peer.Write([]byte{0, 90, 0, 0, 0, 0, 0, 0}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(peer, buf[:1]); err != nil || buf[0] != 123 {
			t.Fatal("нет данных после CONNECT")
		}
	}
}
