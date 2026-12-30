//go:build linux

package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman/outbound"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func readNetworkFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func listenTestTransport(ctx context.Context, dest xnet.Destination, settings *internet.MemoryStreamConfig, handle func(stat.Connection)) (internet.Listener, error) {
	return core.Transports[settings.ProtocolName].Listen(ctx, dest.Address, dest.Port, settings, func(_ context.Context, c stat.Connection) { handle(c) })
}

func testCandidateRawTLS(t *testing.T, g *socketGuard) {
	testRawTLSHandshakes(t, g.sockets, func(t *testing.T, config, address string) (rawTLSDial, func()) {
		inst, stop := g.start(t, config, socketPolicy{"tcp", address, false})
		h := inst.Outbound.GetHandler("proxy").(*outbound.Handler)
		return h.Transport.Dial, stop
	})
}

func testCandidateTransports(t *testing.T, g *socketGuard) {
	var streams map[string]json.RawMessage
	if err := json.Unmarshal(readNetworkFixture(t, "xray-transport-session.json"), &streams); err != nil {
		t.Fatal(err)
	}
	streams["packet-up"] = readPacketUpFixture(t).Stream
	streams["ws"] = json.RawMessage(`{"network":"ws","wsSettings":{"host":"payload.example.test","path":"/payload"}}`)
	streams["httpupgrade"] = json.RawMessage(`{"network":"httpupgrade","httpupgradeSettings":{"host":"payload.example.test","path":"/payload"}}`)
	for _, tc := range []struct{ name, alpn string }{
		{"ws", "http/1.1"}, {"httpupgrade", "http/1.1"}, {"grpc", "h2"},
		{"xhttp", "h2"}, {"xhttp", "h3"}, {"packet-up", "h2"}, {"packet-up", "h3"},
	} {
		t.Run(tc.name+"/"+tc.alpn, func(t *testing.T) {
			fields := streams[tc.name]
			if len(fields) < 3 || fields[0] != '{' {
				t.Fatal("нет настроек транспорта")
			}
			peer := newTransportPeer(t, string(fields[1:len(fields)-1]), tc.alpn)
			checkCandidateTransport(t, g, peer, tc.alpn == "h3", tc.name == "packet-up")
		})
	}
}

// Используем настоящий транспорт исходящего обработчика, оставляя
// поверх TLS только эхо. Это позволяет отдельно проверить замену
// клиента XMUX и отказ защиты второго сокета при первом POST.
func checkCandidateTransport(t *testing.T, g *socketGuard, p *packetUpPeer, quic, rotation bool) {
	network := "tcp"
	if quic {
		network = "udp"
	}
	start := func(deny bool) (*outbound.Handler, func()) {
		t.Helper()
		inst, stop := g.start(t, string(p.config), socketPolicy{network, p.dest.NetAddr(), deny})
		h := inst.Outbound.GetHandler("proxy").(*outbound.Handler)
		if owner := activeTransport.Load(); owner == nil || owner.id != transportOwnerID(h.StreamSettings.SocketSettings) {
			t.Fatal("транспорт не получил номер сеанса")
		}
		return h, stop
	}
	dial := func(h *outbound.Handler, allow bool) net.Conn {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		t.Cleanup(cancel)
		c, err := h.Transport.Dial(ctx, p.dest)
		if (err == nil) != allow || (c != nil) != allow {
			t.Fatalf("ожидался успех %t, получена ошибка %v", allow, err)
		}
		if c != nil {
			t.Cleanup(func() { _ = c.Close() })
		}
		return c
	}
	old, stop := start(false)
	c := dial(old, true)
	p.echo(t, c, 1)
	p.echo(t, c, 2)
	if old.StreamSettings.ProtocolName == managedGRPC {
		second := dial(old, true)
		p.echo(t, second, 5)
		if len(g.sockets) != 1 {
			t.Fatal("два потока gRPC не разделяют канал")
		}
		if err := second.Close(); err != nil {
			t.Fatal(err)
		}
		p.echo(t, c, 6)
	}
	minimum := 1
	if rotation {
		minimum = 2
	}
	if len(snapshotTransportSockets(t, activeTransport.Load(), quic)) < minimum {
		t.Fatal("не учтены все физические сокеты")
	}
	stop()
	before := p.received.Load()
	denied, stop := start(true)
	dial(denied, false)
	stop()
	if rotation {
		counter := &packetUpCounter{refused: make(chan struct{})}
		g.rotation.Store(counter)
		t.Cleanup(func() { g.rotation.Store(nil) })
		partial, stop := start(false)
		conn := dial(partial, true)
		if counter.calls.Load() != 1 {
			t.Fatal("первый запрос должен использовать один сокет")
		}
		if _, err := conn.Write([]byte{7}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-counter.refused:
		case <-time.After(4 * time.Second):
			t.Fatal("клиент XMUX не запросил защиту следующего сокета")
		}
		stop()
		g.rotation.Store(nil)
	}
	if p.received.Load() != before {
		t.Fatal("данные доставлены при отказе защиты")
	}
	fresh, finish := start(false)
	if transportOwnerID(old.StreamSettings.SocketSettings) == transportOwnerID(fresh.StreamSettings.SocketSettings) {
		t.Fatal("номер сеанса повторился")
	}
	next := dial(fresh, true)
	p.echo(t, next, 3)
	calls := len(g.sockets)
	if _, err := c.Write([]byte("late")); err == nil {
		t.Fatal("старый поток принял данные")
	}
	dial(old, false)
	if len(g.sockets) != calls {
		t.Fatal("старый транспорт обратился к защите нового сеанса")
	}
	p.echo(t, next, 4)
	finish()
}

func TestCandidateTransportRollback(t *testing.T) {
	config := `{"log":{"loglevel":"none"},"outbounds":[{"tag":"proxy","protocol":"trojan","settings":{"address":"127.0.0.1","port":443,"password":"test"},"streamSettings":{"network":"grpc","grpcSettings":{"serviceName":"payload"}}}]}`
	pb, err := candidateConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	pb.Outbound[0].ProxySettings.Type = "invalid.test"
	before := transportSerial.Load()
	if inst, err := newCandidateInstance(pb); err == nil || inst != nil || before == transportSerial.Load() || activeTransport.Load() != nil {
		t.Fatal("ошибка сборки не отозвала транспорт")
	}
}

func connectFixture(t *testing.T) *connectPeer { t.Helper(); return loadConnectFixture(t) }

func testCandidateHTTPS(t *testing.T, g *socketGuard) {
	start := func(p *connectPeer, name, password string, deny bool) (*core.Instance, func()) {
		t.Helper()
		cfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"stats":{},"policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},"outbounds":[%s]}`, p.outbound("proxy", name, password))
		inst, stop := g.start(t, cfg, socketPolicy{"tcp", p.server.Listener.Addr().String(), deny})
		if activeTransport.Load() == nil {
			t.Fatal("у HTTPS CONNECT отсутствует владелец")
		}
		return inst, stop
	}
	p := newConnectPeer(t)
	const password = "test-password"
	first, stop := start(p, p.Address, password, false)
	exchangeConnectOn(t, first, "proxy", p.Target, true)
	exchangeConnectOn(t, first, "proxy", p.OtherTarget, true)
	if p.sockets.Load() != 1 || p.accepted.Load() != 2 {
		t.Fatal("не переиспользован канал HTTP/2")
	}
	stop()
	denied, stop := start(p, p.Address, password, true)
	exchangeConnectOn(t, denied, "proxy", p.Target, false)
	stop()
	if p.sockets.Load() != 1 {
		t.Fatal("прокси принял незащищённое подключение")
	}
	badTLS, stop := start(p, p.WrongName, password, false)
	exchangeConnectOn(t, badTLS, "proxy", p.Target, false)
	if p.requests.Load() != 2 || len(snapshotTransportSockets(t, activeTransport.Load(), false)) != 0 {
		t.Fatal("ошибка изоляции после отказа TLS")
	}
	stop()
	badAuth, stop := start(p, p.Address, "invalid", false)
	exchangeConnectOn(t, badAuth, "proxy", p.Target, false)
	stop()
	if p.requests.Load() != 3 || p.accepted.Load() != 2 {
		t.Fatal("не проверен отказ авторизации")
	}
	next, stop := start(p, p.Address, password, false)
	exchangeConnectOn(t, next, "proxy", p.Target, true)
	stop()
	if p.accepted.Load() != 3 {
		t.Fatal("нет обмена после перезапуска")
	}
	busy := newConnectPeer(t)
	pending, stop := start(busy, busy.Address, password, false)
	checkConnectStop(t, busy, pending, stop)

	plain := newNoALPNPeer(t)
	plain.ALPN = plain.StrictALPN
	strict, stop := start(plain, plain.Address, password, false)
	exchangeConnectOn(t, strict, "proxy", plain.Target, false)
	stop()
	plain.ALPN = json.RawMessage(`["http/1.1"]`)
	allowed, stop := start(plain, plain.Address, password, false)
	exchangeConnectOn(t, allowed, "proxy", plain.Target, true)
	stop()
	if plain.requests.Load() != 1 {
		t.Fatal("нарушена политика ALPN")
	}

	plain.ALPN = json.RawMessage(`["h3"]`)
	cfg, err := candidateConfig(fmt.Sprintf(`{"outbounds":[%s]}`, plain.outbound("proxy", plain.Address, password)))
	if err != nil {
		t.Fatal(err)
	}
	if inst, err := newCandidateInstance(cfg); !errors.Is(err, errHTTPSConfig) || inst != nil || activeTransport.Load() != nil {
		t.Fatal("недопустимый ALPN дошёл до запуска транспорта")
	}
}

func TestCandidateXHTTPInput(t *testing.T) {
	f := readPacketUpFixture(t)
	for _, key := range []string{"xhttpSettings", "splithttpSettings"} {
		for _, invalid := range f.Invalid {
			for _, nested := range []bool{false, true} {
				fields := string(invalid)
				if nested {
					fields = `{"extra":` + fields + `}`
				}
				cfg := fmt.Sprintf(`{"outbounds":[{"protocol":"freedom","streamSettings":{"network":"xhttp",%q:%s}}]}`, key, fields)
				var refusal *Error
				if pb, err := candidateConfig(cfg); pb != nil || !errors.As(err, &refusal) || refusal.Kind != KindConfig {
					t.Fatalf("ожидался отказ D-132 для %s, extra=%t: %v", key, nested, err)
				}
			}
		}
	}
}
