//go:build linux

package bridge

import (
	"bytes"
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/transport/internet"
)

func startPayloadPeer(t *testing.T, config string) {
	t.Helper()
	peer := os.Getenv("DPPASS_TLS_TEST_PEER")
	if peer == "" {
		t.Fatal("нужен отдельный процесс сервера Xray")
	}
	startIsolatedPayloadPeer(t, peer, config)
}

func (g *socketGuard) startVLESS(t *testing.T, config, host string, port int, protect, wantSocket bool) payloadClient {
	t.Helper()
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	instance, _ := g.openSession(t, config, socketPolicy{"tcp", addr, !protect}, false, wantSocket)
	parent := runtime.ContextWithInstance(t.Context(), instance)
	inbound := session.ContextWithInbound(parent, &session.Inbound{Tag: "tun-in"})
	return payloadClient{
		instance: instance,
		probeDNS: func(target string, timeout time.Duration) ProbeResult {
			return probeProxyDNS(instance, target, timeout)
		},
		checkHTTP3: func(t *testing.T, target *h3PayloadTarget, dest xnet.Destination) {
			t.Helper()
			// Новое соединение QUIC на каждой итерации. Ошибка любой
			// передачи прерывает серию без повторной отправки запроса.
			for range 10 {
				up, down := candidateTraffic(t, instance)
				target.checkVia(t, inbound, dest, func(ctx context.Context, adapter *net.UDPConn) error {
					link := &buf.Link{Reader: buf.NewPacketReader(adapter), Writer: buf.NewWriter(adapter)}
					return instance.Dispatcher.DispatchLink(ctx, dest, link)
				})
				assertTraffic(t, instance, "HTTP/3 VLESS", up, down, len(target.upload), len(target.download), false)
			}
		},
		checkDrop: func(t *testing.T, dest xnet.Destination, payload []byte) {
			// В 26.12.22 DropUDP вычитывает вход до EOF или простоя.
			// Подаём конечный поток и требуем именно отказ Vision.
			t.Helper()
			ctx, cancel := context.WithTimeout(inbound, 2*time.Second)
			defer cancel()
			tracked := &outboundError{}
			ctx = session.TrackedConnectionError(ctx, tracked)
			input := bytes.NewReader(payload)
			var reply bytes.Buffer
			link := &buf.Link{Reader: buf.NewReader(input), Writer: buf.NewWriter(&reply)}
			err := instance.Dispatcher.DispatchLink(ctx, dest, link)
			cause := tracked.get()
			if err != nil || ctx.Err() != nil || input.Len() != 0 || reply.Len() != 0 ||
				cause == nil || !strings.Contains(cause.Error(), "XTLS rejected UDP/443 traffic") {
				t.Fatalf("ожидался запрет UDP/443, не прочитано %d, ответ %d, диспетчер %v, контекст %v, исходящий %v",
					input.Len(), reply.Len(), err, ctx.Err(), cause)
			}
		},
	}
}

func TestCandidateVLESS(t *testing.T) {
	// Одновременно проверяем 5 потоков и 8 DNS-проб. При отказе
	// защиты Xray может повторить подключение к тому же адресу.
	g := &socketGuard{sockets: make(chan syscall.RawConn, 128)}
	if err := internet.RegisterDialerController(g.control); err != nil {
		t.Fatal(err)
	}
	installCandidateGuard(t, g)
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			t.Run("plain", func(t *testing.T) {
				runVLESSPayload(t, host, "", realityTestSecurity(t), g.startVLESS)
			})
			t.Run("vision", func(t *testing.T) {
				runVLESSPayload(t, host, "xtls-rprx-vision", realityTestSecurity(t), g.startVLESS)
			})
			t.Run("udp443", func(t *testing.T) {
				runVisionUDP443(t, host, realityTestSecurity(t), 8*time.Second, g.startVLESS)
			})
		})
	}
	if g.unexpected.Load() {
		t.Fatal("неожиданный адрес или лишний сокет на клиенте VLESS")
	}
}
