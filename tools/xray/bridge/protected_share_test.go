//go:build linux || windows

package bridge

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
)

// Real SS2022 client/server traffic: knowing the server key alone cannot replace a revoked client key.
func TestProtectedShareAuthenticatesBothDirectionsAndRevokesClient(t *testing.T) {
	armSockets(nil)
	t.Cleanup(disarmSockets)
	key := func(n byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{n}, 32)) }
	root, allowed, revoked := key(1), key(2), key(3)
	echo, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); io.Copy(conn, conn) }()
		}
	}()
	portListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := portListener.Addr().(*net.TCPAddr).Port
	portListener.Close()
	// Test-only loopback listener; production checkPolicy separately enforces private tether addresses.
	startTestXray(t, fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"shadowsocks","settings":{"method":"2022-blake3-aes-256-gcm","password":%q,"clients":[{"password":%q}],"network":"tcp"}}],"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"]}]}}]}`, port, root, allowed))
	for _, tc := range []struct {
		name, root, client string
		want               bool
	}{
		{"paired", root, allowed, true}, {"revoked", root, revoked, false}, {"false gateway key", key(4), allowed, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := startTestXray(t, fmt.Sprintf(`{"log":{"loglevel":"none"},"outbounds":[{"protocol":"shadowsocks","settings":{"address":"127.0.0.1","port":%d,"method":"2022-blake3-aes-256-gcm","password":%q}}]}`, port, tc.root+":"+tc.client))
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			conn, err := core.Dial(ctx, client, xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(echo.Addr().(*net.TCPAddr).Port)))
			if err != nil {
				if tc.want {
					t.Fatal(err)
				}
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(2 * time.Second))
			message := []byte("protected echo")
			_, err = conn.Write(message)
			got := make([]byte, len(message))
			if err == nil {
				_, err = io.ReadFull(conn, got)
			}
			ok := err == nil && bytes.Equal(got, message)
			if ok != tc.want {
				t.Fatalf("authenticated echo=%v, want %v; error=%v", ok, tc.want, err)
			}
		})
	}
}

func startTestXray(t *testing.T, raw string) *core.Instance {
	t.Helper()
	conf, err := serial.DecodeJSONConfig(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	pb, err := conf.Build()
	if err != nil {
		t.Fatal(err)
	}
	inst, err := core.New(pb)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { inst.Close() })
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	return inst
}

// Sends a real application datagram over each cipher family, through a
// separately running Xray server to an echo target beyond the proxy.
func TestShadowsocksCarriesUDPClassicAnd2022(t *testing.T) {
	armSockets(nil)
	t.Cleanup(disarmSockets)
	echo, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		// В Wine 9 недоступен SIO_UDP_NETRESET. Полный UDP-тест идёт
		// на нативном Windows runner и Linux (D-135).
		if os.Getenv("DPPASS_TEST_UNDER_WINE") == "1" && errors.Is(err, syscall.Errno(10045)) {
			t.Skip("Wine не поддерживает SIO_UDP_NETRESET; тест выполняется на нативном Windows")
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		var buf [1500]byte
		for {
			n, from, err := echo.ReadFrom(buf[:])
			if err != nil {
				return
			}
			_, _ = echo.WriteTo(buf[:n], from)
		}
	}()
	for _, tc := range []struct{ method, password string }{
		{"aes-128-gcm", "test-classic:password"},
		{"aes-256-gcm", "test-classic:password"},
		{"chacha20-ietf-poly1305", "test-classic:password"},
		{"2022-blake3-aes-256-gcm", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))},
	} {
		t.Run(tc.method, func(t *testing.T) {
			portProbe, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			serverPort := portProbe.LocalAddr().(*net.UDPAddr).Port
			_ = portProbe.Close()
			startTestXray(t, fmt.Sprintf(`{
				"log":{"loglevel":"none"},
				"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"shadowsocks",
				"settings":{"method":%q,"password":%q,"network":"udp"}}],
				"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"]}]}}]
			}`, serverPort, tc.method, tc.password))
			client := startTestXray(t, fmt.Sprintf(`{
				"log":{"loglevel":"none"},
				"outbounds":[{"protocol":"shadowsocks","settings":{"address":"127.0.0.1","port":%d,"method":%q,"password":%q}}]
			}`, serverPort, tc.method, tc.password))
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			c, err := core.Dial(ctx, client, xnet.UDPDestination(xnet.LocalHostIP, xnet.Port(echo.LocalAddr().(*net.UDPAddr).Port)))
			if err != nil {
				t.Fatal(err)
			}
			closeConn := sync.OnceFunc(func() { _ = c.Close() })
			defer closeConn()
			stop := context.AfterFunc(ctx, closeConn)
			defer stop()
			for _, size := range []int{32, 1200} {
				payload := bytes.Repeat([]byte{byte(size)}, size)
				if _, err := c.Write(payload); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, size+1)
				n, err := c.Read(got)
				if err != nil || !bytes.Equal(payload, got[:n]) {
					t.Fatalf("UDP echo of %d bytes: got %d bytes, err=%v", size, n, err)
				}
			}
		})
	}
}
