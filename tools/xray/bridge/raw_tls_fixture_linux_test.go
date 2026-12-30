//go:build linux

package bridge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stat"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

type rawTLSDial func(context.Context, xnet.Destination) (stat.Connection, error)
type rawStart func(*testing.T, string, string) (rawTLSDial, func())

func rawSocketOpen(t *testing.T, sockets chan syscall.RawConn) func() bool {
	t.Helper()
	if len(sockets) != 1 {
		t.Fatalf("ожидался один сокет, открыто %d", len(sockets))
	}
	raw := <-sockets
	sockets <- raw // остановка проверяет тот же сокет
	return func() bool { return raw.Control(func(uintptr) {}) == nil }
}

// Сервер уже получил ClientHello и не продолжает рукопожатие до конца
// проверки. Остановка должна сама разблокировать ожидающий Dial.
func stopDuringRawTLS(t *testing.T, dial rawTLSDial, dest xnet.Destination, hello <-chan struct{}, stop func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	failed := make(chan bool, 1)
	go func() {
		c, err := dial(ctx, dest)
		if c != nil {
			_ = c.Close()
		}
		failed <- c == nil && err != nil
	}()
	select {
	case <-hello:
	case <-failed:
		t.Fatal("Dial завершён до ClientHello")
	case <-ctx.Done():
		t.Fatal("сервер не получил ClientHello")
	}
	stop()
	select {
	case ok := <-failed:
		if !ok || ctx.Err() != nil {
			t.Fatal("ожидался отказ TLS до истечения срока Dial")
		}
	case <-ctx.Done():
		t.Fatal("после Stop не завершилось рукопожатие")
	}
}

// Проверяем именно транспорт из исходящего обработчика. Повторные попытки
// самого протокола не должны скрыть состояние сокета в момент возврата Dial.
func testRawTLSHandshakes(t *testing.T, sockets chan syscall.RawConn, start rawStart) {
	const name = "raw.example.test"
	cert, key := loopbackTLSCertificate(t, name)
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.NotFoundHandler())
			_ = server.Listener.Close()
			listener, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
			if err != nil {
				t.Fatal(err)
			}
			server.Listener = listener
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			hello := make(chan struct{}, 1)
			release := make(chan struct{})
			server.TLS = &tls.Config{
				Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13,
				GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
					if info.ServerName == "pending.example.test" {
						select {
						case hello <- struct{}{}:
							<-release
						case <-release:
						}
					}
					return nil, nil
				},
			}
			server.StartTLS()
			t.Cleanup(server.Close)
			t.Cleanup(func() { close(release) })
			addr := server.Listener.Addr().(*net.TCPAddr)
			dest := xnet.TCPDestination(xnet.IPAddress(addr.IP), xnet.Port(addr.Port))
			const id = `"id":"00000000-0000-4000-8000-000000000022"`
			const vless = id + `,"encryption":"none"`
			for _, profile := range []struct{ label, protocol, fields, fingerprint string }{
				{"vmess", "vmess", id + `,"security":"auto"`, ""},
				{"trojan", "trojan", `"password":"test"`, ""},
				{"vless", "vless", vless, ""},
				// В Xray пустое значение выбирает uTLS. Здесь отдельно
				// проверяем штатный TLS Go с той же проверкой сертификата.
				{"vision", "vless", vless + `,"flow":"xtls-rprx-vision"`, "unsafe"},
				{"vision-udp443", "vless", vless + `,"flow":"xtls-rprx-vision-udp443"`, "chrome"},
			} {
				for _, mode := range []string{"untrusted", "wrong-name", "pending", "trusted"} {
					t.Run(profile.label+"/"+mode, func(t *testing.T) {
						sni := name
						trust := fmt.Sprintf(`,"certificates":[{"usage":"verify","certificateFile":%q}]`, cert)
						switch mode {
						case "untrusted":
							trust = ""
						case "wrong-name":
							sni = "wrong.example.test"
						case "pending":
							sni = "pending.example.test"
						}
						config := fmt.Sprintf(`{"log":{"loglevel":"none"},"stats":{},
							"policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
							"outbounds":[{"tag":"proxy","protocol":%q,"settings":{"address":%q,"port":%d,%s},
							"streamSettings":{"network":"raw","security":"tls","tlsSettings":{
							"serverName":%q,"fingerprint":%q,"alpn":["http/1.1"]%s}}}]}`,
							profile.protocol, host, addr.Port, profile.fields, sni, profile.fingerprint, trust)
						dial, stop := start(t, config, dest.NetAddr())
						if mode == "pending" {
							stopDuringRawTLS(t, dial, dest, hello, stop)
							return
						}
						ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
						defer cancel()
						conn, err := dial(ctx, dest)
						open := rawSocketOpen(t, sockets)
						if mode == "trusted" {
							if err != nil || conn == nil || !open() {
								t.Fatalf("нет соединения после успешного TLS: %v", err)
							}
							// Vision извлекает конкретный тип TLS, обёртка сломает поток.
							_, rightType := conn.(*xtls.UConn)
							if profile.fingerprint == "unsafe" {
								_, rightType = conn.(*xtls.Conn)
							}
							if !rightType || conn.(xtls.Interface).NegotiatedProtocol() != "http/1.1" {
								t.Fatalf("изменён тип TLS или ALPN: %T", conn)
							}
							t.Cleanup(func() { _ = conn.Close() })
						} else {
							var unknown x509.UnknownAuthorityError
							var wrong x509.HostnameError
							if conn != nil || (mode == "untrusted" && !errors.As(err, &unknown)) ||
								(mode == "wrong-name" && !errors.As(err, &wrong)) {
								t.Fatalf("неожиданный результат проверки TLS: %v", err)
							}
							if open() {
								t.Error("после отказа TLS сокет открыт")
							}
						}
						stop()
						if open() {
							t.Error("после Stop сокет открыт")
						}
					})
				}
			}
		})
	}
}
