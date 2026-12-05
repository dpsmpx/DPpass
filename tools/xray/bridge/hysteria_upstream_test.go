//go:build linux

package bridge

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	hy "github.com/apernet/hysteria/core/v2/server"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

const hysteriaTestName, hysteriaTestAuth = "hysteria.example.test", "test-hysteria-auth"

type hysteriaTestAuthenticator struct{ attempts atomic.Int32 }

func (a *hysteriaTestAuthenticator) Authenticate(_ net.Addr, auth string, _ uint64) (bool, string) {
	a.attempts.Add(1)
	return auth == hysteriaTestAuth, "test"
}

func TestUpstreamHysteriaTCPAndUDP(t *testing.T) {
	if os.Getenv("DPPASS_TEST_HYSTERIA_CLIENT") != "" {
		runHysteriaTestClient(t)
		return
	}
	certFile, keyFile := loopbackTLSCertificate(t, hysteriaTestName)
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	// Отдельный процесс для клиента: Go загружает системные корни TLS один раз.
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			loopback := net.JoinHostPort(host, "0")
			packet, err := net.ListenPacket("udp", loopback)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = packet.Close() })
			auth := &hysteriaTestAuthenticator{}
			server, err := hy.NewServer(&hy.Config{
				Conn: packet, TLSConfig: hy.TLSConfig{Certificates: []tls.Certificate{cert}},
				Authenticator: auth,
			})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() { defer close(done); _ = server.Serve() }()
			t.Cleanup(func() { _ = server.Close(); <-done })
			targets := hysteriaEchoTargets(t, loopback)
			for _, tc := range []struct{ mode, roots string }{
				{"trusted", certFile}, {"untrusted", t.TempDir() + "/absent.pem"},
			} {
				t.Run(tc.mode, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
					defer cancel()
					cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestUpstreamHysteriaTCPAndUDP$", "-test.v")
					cmd.Env = append(os.Environ(),
						"DPPASS_TEST_HYSTERIA_CLIENT="+tc.mode,
						"DPPASS_TEST_HYSTERIA_PEER="+packet.LocalAddr().String(),
						"DPPASS_TEST_HYSTERIA_TCP="+targets[0], "DPPASS_TEST_HYSTERIA_UDP="+targets[1],
						"SSL_CERT_FILE="+tc.roots, "SSL_CERT_DIR="+t.TempDir(),
					)
					if output, err := cmd.CombinedOutput(); err != nil {
						t.Fatalf("клиент Hysteria 2: %v\n%s", err, output)
					}
				})
			}
			if got := auth.attempts.Load(); got != 2 {
				t.Fatalf("запросы аутентификации: %d, ожидалось два доверенных подключения", got)
			}
		})
	}
}

func hysteriaEchoTargets(t *testing.T, loopback string) [2]string {
	t.Helper()
	tcp, err := net.Listen("tcp", loopback)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tcp.Close() })
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	udp, err := net.ListenPacket("udp", loopback)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	go func() {
		var payload [4096]byte
		for {
			n, from, err := udp.ReadFrom(payload[:])
			if err != nil {
				return
			}
			_, _ = udp.WriteTo(payload[:n], from)
		}
	}()
	return [2]string{tcp.Addr().String(), udp.LocalAddr().String()}
}

func runHysteriaTestClient(t *testing.T) {
	t.Helper()
	setup(t)
	host, port, err := net.SplitHostPort(os.Getenv("DPPASS_TEST_HYSTERIA_PEER"))
	if err != nil {
		t.Fatal(err)
	}
	config := []byte(fmt.Sprintf(`{
		"log":{"loglevel":"none"},"stats":{},
		"policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
		"outbounds":[{"tag":"proxy","protocol":%q,"settings":{
			"address":%q,"port":%s,"auth":%q,"server_name":%q
		}}]
	}`, upstreamHysteriaProtocol, host, port, hysteriaTestAuth, hysteriaTestName))
	cases := []struct {
		name        string
		allow, echo bool
	}{{"untrusted CA", true, false}}
	if os.Getenv("DPPASS_TEST_HYSTERIA_CLIENT") == "trusted" {
		cases = []struct {
			name        string
			allow, echo bool
		}{{"protected", true, true}, {"protection refused", false, false}, {"restart", true, true}}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			protector := &recorder{allow: tc.allow, fds: make(chan int, 8)}
			if err := Start(config, NoTun, protector); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := Stop(); err != nil {
					t.Error(err)
				}
			})
			for _, endpoint := range []string{
				"tcp:" + os.Getenv("DPPASS_TEST_HYSTERIA_TCP"), "udp:" + os.Getenv("DPPASS_TEST_HYSTERIA_UDP"),
			} {
				dest, err := xnet.ParseDestination(endpoint)
				if err != nil {
					t.Fatal(err)
				}
				if err := exchangeUpstreamHysteria(dest); (err == nil) != tc.echo {
					t.Fatalf("%s: ожидался ответ %v, ошибка %v", endpoint, tc.echo, err)
				}
			}
			if len(protector.fds) == 0 || (tc.echo && len(protector.fds) != 1) {
				t.Errorf("ожидался один защищённый QUIC-сокет на успешную сессию, получено %d", len(protector.fds))
			}
			if up, down, _ := Traffic(); tc.echo && (up <= 0 || down <= 0) {
				t.Errorf("счётчики TCP/UDP: %d / %d", up, down)
			}
		})
	}
}

func exchangeUpstreamHysteria(target xnet.Destination) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	conn, err := core.Dial(ctx, current, target)
	if err != nil {
		return err
	}
	closeConn := sync.OnceFunc(func() { _ = conn.Close() })
	defer closeConn()
	stop := context.AfterFunc(ctx, closeConn)
	defer stop()
	for _, size := range []int{32, 512, 1200, 2048} {
		msg := bytes.Repeat([]byte{byte(size%251 + 1)}, size)
		if _, err := conn.Write(msg); err != nil {
			return err
		}
		reply := make([]byte, size+1)
		var n int
		if target.Network == xnet.Network_UDP {
			n, err = conn.Read(reply)
		} else {
			n, err = io.ReadFull(conn, reply[:size])
		}
		if err != nil {
			return err
		}
		if !bytes.Equal(msg, reply[:n]) {
			return fmt.Errorf("ответ отличается: %d байт из %d", n, size)
		}
	}
	return nil
}

func TestUpstreamHysteriaStopDuringHandshake(t *testing.T) {
	setup(t)
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	config := []byte(fmt.Sprintf(`{
		"log":{"loglevel":"none"},"stats":{},
		"policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
		"outbounds":[{"tag":"proxy","protocol":%q,"settings":{
			"address":"127.0.0.1","port":%d,"auth":%q,"server_name":%q
		}}]
	}`, upstreamHysteriaProtocol, server.LocalAddr().(*net.UDPAddr).Port, hysteriaTestAuth, hysteriaTestName))
	protector := &recorder{allow: true, fds: make(chan int, 8)}
	if err := Start(config, NoTun, protector); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := core.Dial(ctx, current, xnet.TCPDestination(xnet.LocalHostIP, 443))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("test")); err != nil {
		t.Fatal(err)
	}
	// Дождаться первого пакета QUIC, а затем оставить клиента без ответа.
	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := server.ReadFrom(make([]byte, 1500)); err != nil {
		t.Fatalf("не началось рукопожатие QUIC: %v", err)
	}
	stop := make(chan error, 1)
	go func() { stop <- Stop() }()
	select {
	case err := <-stop:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("Stop ожидал ответа сервера Hysteria 2")
	}
}
