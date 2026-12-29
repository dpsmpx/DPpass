//go:build linux

package bridge

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	hy "github.com/apernet/hysteria/core/v2/server"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport/internet"
)

// Запускается в отдельном процессе. Здесь нет моста DPpass, TUN и
// платформенной защиты. Проверяем владение сокетом самого ядра.
func TestCandidateHysteria(t *testing.T) {
	certFile, keyFile := loopbackTLSCertificate(t, hysteriaTestName)
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", certFile)
	t.Setenv("SSL_CERT_DIR", t.TempDir())
	sockets := make(chan syscall.RawConn, 16)
	if err := internet.RegisterDialerController(func(network, _ string, socket syscall.RawConn) error {
		if !strings.HasPrefix(network, "udp") {
			return fmt.Errorf("неожиданный внешний транспорт %s", network)
		}
		select {
		case sockets <- socket:
			return nil
		default:
			return fmt.Errorf("слишком много внешних сокетов")
		}
	}); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			loopback := net.JoinHostPort(host, "0")
			packet, err := net.ListenPacket("udp", loopback)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = packet.Close() })
			targets := loopbackEchoTargets(t, loopback)
			auth := &hysteriaTestAuthenticator{watchTCP: targets[0], watchUDP: targets[1]}
			server, err := hy.NewServer(&hy.Config{
				Conn: packet, TLSConfig: hy.TLSConfig{Certificates: []tls.Certificate{cert}},
				Authenticator: auth, EventLogger: auth,
			})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() { defer close(done); _ = server.Serve() }()
			t.Cleanup(func() { _ = server.Close(); <-done })
			port := fmt.Sprint(packet.LocalAddr().(*net.UDPAddr).Port)
			for _, tc := range []struct {
				label, password, name string
				wantEcho, wantRefusal bool
			}{
				{"trusted", hysteriaTestAuth, hysteriaTestName, true, false},
				{"wrong-name", hysteriaTestAuth, "other.example.test", false, false},
				{"untrusted", hysteriaTestAuth, hysteriaTestName, false, false},
				{"wrong-auth", hysteriaTestAuth + "x", hysteriaTestName, false, true},
				{"restart", hysteriaTestAuth, hysteriaTestName, true, false},
			} {
				t.Run(tc.label, func(t *testing.T) {
					accepted, refused := auth.accepted.Load(), auth.refused.Load()
					config := hysteriaTestConfig("hysteria", host, port, tc.password, tc.name)
					if tc.label == "untrusted" {
						config = strings.Replace(config, `"useSystemCA":true`, `"useSystemCA":false`, 1)
					}
					instance := startCandidate(t, config, sockets)
					for i, network := range []string{"tcp", "udp"} {
						dest, err := xnet.ParseDestination(network + ":" + targets[i])
						if err != nil {
							t.Fatal(err)
						}
						err = exchangeCoreEchoSizes(instance, dest, []int{32, 512, 1200, 2048})
						if (err == nil) != tc.wantEcho {
							t.Fatalf("%s: ожидался ответ %t, ошибка %v", network, tc.wantEcho, err)
						}
					}
					if tc.wantEcho {
						h3 := newH3PayloadTarget(t, net.ParseIP(host))
						parent := runtime.ContextWithInstance(context.Background(), instance)
						inbound := session.ContextWithInbound(parent, &session.Inbound{Tag: "tun-in"})
						h3.checkVia(t, inbound, h3.destination(), func(ctx context.Context, adapter *net.UDPConn) error {
							link := &buf.Link{Reader: buf.NewPacketReader(adapter), Writer: buf.NewWriter(adapter)}
							return instance.Dispatcher.DispatchLink(ctx, h3.destination(), link)
						})
					}
					if (auth.accepted.Load() > accepted) != tc.wantEcho || (auth.refused.Load() > refused) != tc.wantRefusal {
						t.Error("неожиданный результат аутентификации на сервере")
					}
					if tc.wantEcho && len(sockets) != 1 {
						t.Errorf("ожидался один общий сокет, открыто %d", len(sockets))
					}
				})
			}
			t.Run("stop-during-handshake", func(t *testing.T) {
				silent, err := net.ListenPacket("udp", loopback)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = silent.Close() })
				port := fmt.Sprint(silent.LocalAddr().(*net.UDPAddr).Port)
				config := hysteriaTestConfig("hysteria", host, port, hysteriaTestAuth, hysteriaTestName)
				var conn net.Conn
				t.Cleanup(func() {
					if conn != nil {
						_ = conn.Close()
					}
				})
				// Сначала закрываем ядро, пока запрос ещё ожидает TLS.
				instance := startCandidate(t, config, sockets)
				conn, err = core.Dial(context.Background(), instance, xnet.TCPDestination(xnet.LocalHostIP, 443))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := conn.Write([]byte("test")); err != nil {
					t.Fatal(err)
				}
				_ = silent.SetReadDeadline(time.Now().Add(2 * time.Second))
				if _, _, err := silent.ReadFrom(make([]byte, 1500)); err != nil {
					t.Fatalf("первый пакет QUIC не пришёл: %v", err)
				}
			})
			if auth.accepted.Load() != 2 || auth.tcpHits.Load() != 2 || auth.udpHits.Load() != 2 {
				t.Error("сервер не подтвердил два независимых сеанса TCP и UDP")
			}
		})
	}
}

func startCandidate(t *testing.T, config string, sockets <-chan syscall.RawConn) *core.Instance {
	t.Helper()
	pb, err := serial.LoadJSONConfig(strings.NewReader(config))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := core.New(pb)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		done := make(chan error, 1)
		go func() { done <- instance.Close() }()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("закрытие ядра не завершилось за 2 с")
		}
		if len(sockets) == 0 {
			t.Fatal("не наблюдался внешний сокет")
		}
		for len(sockets) > 0 {
			if (<-sockets).Control(func(uintptr) {}) == nil {
				t.Error("после Close остаётся открытым сокет QUIC")
			}
		}
	})
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	return instance
}
