//go:build linux

package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type packetUpFixture struct {
	Stream  json.RawMessage
	Invalid []json.RawMessage
}

func readPacketUpFixture(t *testing.T) packetUpFixture {
	t.Helper()
	raw, err := os.ReadFile("../../../tests/data/network/xhttp-packet-up.json")
	if err != nil {
		t.Fatal(err)
	}
	var f packetUpFixture
	if err := json.Unmarshal(raw, &f); err != nil || len(f.Stream) < 3 || len(f.Invalid) != 2 {
		t.Fatalf("повреждён пример packet-up: %v", err)
	}
	return f
}

func TestXHTTPPacketConfig(t *testing.T) {
	setup(t)
	f := readPacketUpFixture(t)
	for _, key := range []string{"xhttpSettings", "splithttpSettings"} {
		for _, nested := range []bool{false, true} {
			config := func(fields string) []byte {
				if nested {
					fields = `"extra":{` + fields + `}`
				}
				return []byte(fmt.Sprintf(`{"outbounds":[{"protocol":"freedom","streamSettings":{"network":"xhttp",%q:{"mode":"packet-up",%s}}}]}`, key, fields))
			}
			for _, good := range []string{`"scMaxEachPostBytes":0`, `"scMaxEachPostBytes":"1-8192"`} {
				if full, err := Validate(config(good)); err != nil || !full {
					t.Fatalf("допустимое значение %s: %v", key, err)
				}
			}
			for i, bad := range f.Invalid {
				raw := config(string(bad[1 : len(bad)-1]))
				before := transportSerial.Load()
				_, validation := Validate(raw)
				for _, err := range []error{validation, Start(raw, NoTun, nil)} {
					if err == nil || kindOf(t, err) != KindConfig || !strings.Contains(err.Error(), "D-132") {
						t.Errorf("ожидался отказ D-132 для настройки %d, %s, extra=%t: %v", i, key, nested, err)
					}
				}
				if transportSerial.Load() != before || Occupied() {
					t.Fatal("недопустимые настройки дошли до запуска сеанса")
				}
			}
		}
	}
}

func TestXHTTPPacketExtra(t *testing.T) {
	setup(t)
	for _, field := range []string{
		`"scMaxEachPostBytes":-1`,
		`"scMaxEachPostBytes":"8192-0"`,
		`"extra":{"scMaxEachPostBytes":"test-invalid-size"}`,
	} {
		in := fmt.Sprintf(`{"tag":"tun-in","protocol":"tun","settings":{"mtu":1500},
			"streamSettings":{"network":"xhttp","xhttpSettings":{%s}}}`, field)
		_, err := Validate(cfg(in))
		if err == nil || kindOf(t, err) != KindConfig || !strings.Contains(err.Error(), "D-132") ||
			strings.Contains(err.Error(), "test-invalid-size") {
			t.Fatalf("ожидался отказ D-132 без содержимого extra: %v", err)
		}
	}
}

type packetUpPeer struct {
	dest     xnet.Destination
	config   []byte
	received atomic.Int64
}

func newPacketUpPeer(t *testing.T, alpn string) *packetUpPeer {
	t.Helper()
	setup(t)
	f := readPacketUpFixture(t)
	fields := f.Stream[1 : len(f.Stream)-1]
	cert, key := loopbackTLSCertificate(t, "payload.example.test")
	var server conf.StreamConfig
	if err := json.Unmarshal([]byte(fmt.Sprintf(`{%s,"security":"tls","tlsSettings":{"alpn":[%q],
        "certificates":[{"certificateFile":%q,"keyFile":%q,"oneTimeLoading":true}]}}`, fields, alpn, cert, key)), &server); err != nil {
		t.Fatal(err)
	}
	cfg, err := server.Build()
	if err != nil {
		t.Fatal(err)
	}
	memory, err := internet.ToMemoryStreamConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := &packetUpPeer{dest: xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(dualPayloadPort(t)))}
	listener, err := internet.ListenTCP(t.Context(), p.dest.Address, p.dest.Port, memory, func(c stat.Connection) {
		go func() {
			defer c.Close()
			var b [2048]byte
			for {
				n, err := c.Read(b[:])
				if n > 0 {
					p.received.Add(int64(n))
					if _, err := c.Write(b[:n]); err != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	p.config = []byte(fmt.Sprintf(`{"log":{"loglevel":"none"},"stats":{},
        "policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
        "outbounds":[{"tag":"proxy","protocol":"trojan","settings":{"address":"127.0.0.1","port":%d,"password":"test"},
        "streamSettings":{%s,"security":"tls","tlsSettings":{"alpn":[%q],"serverName":"payload.example.test",
        "certificates":[{"usage":"verify","certificateFile":%q}]}}}]}`, p.dest.Port, fields, alpn, cert))
	return p
}

type packetUpCounter struct {
	calls   atomic.Int32
	refused chan struct{}
}

func (p *packetUpCounter) Protect(int) bool {
	n := p.calls.Add(1)
	if p.refused == nil || n == 1 {
		return true
	}
	if n == 2 {
		close(p.refused)
	}
	return false
}

// Извлекаем настройки после установки номера сеанса тем же путём, что и у Start.
func (p *packetUpPeer) start(t *testing.T, guard Protector) *internet.MemoryStreamConfig {
	t.Helper()
	if err := Start(p.config, NoTun, guard); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := Stop(); err != nil {
			t.Error(err)
		}
	})
	handler := current.GetFeature(outbound.ManagerType()).(outbound.Manager).GetHandler("proxy")
	msg, err := handler.SenderSettings().GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	stream, err := internet.ToMemoryStreamConfig(msg.(*proxyman.SenderConfig).StreamSettings)
	if err != nil {
		t.Fatal(err)
	}
	if owner := activeTransport.Load(); owner == nil || owner.id != transportOwnerID(stream.SocketSettings) {
		t.Fatal("нет владельца XHTTP")
	}
	return stream
}

func (p *packetUpPeer) dial(t *testing.T, ctx context.Context, stream *internet.MemoryStreamConfig) net.Conn {
	t.Helper()
	c, err := internet.Dial(ctx, p.dest, stream)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func (p *packetUpPeer) echo(t *testing.T, c net.Conn, marker byte) {
	t.Helper()
	expected := bytes.Repeat([]byte{marker}, 512)
	before := p.received.Load()
	cancel := time.AfterFunc(4*time.Second, func() { _ = c.Close() })
	defer cancel.Stop()
	if n, err := c.Write(expected); n != len(expected) || err != nil {
		t.Fatalf("запись %d: %v", n, err)
	}
	result := make([]byte, len(expected))
	if _, err := io.ReadFull(c, result); err != nil || !bytes.Equal(expected, result) || p.received.Load() != before+int64(len(expected)) {
		t.Fatalf("ошибка доставки packet-up для метки %d: %v", marker, err)
	}
}

func TestXHTTPPacketRotation(t *testing.T) {
	for _, alpn := range []string{"h2", "h3"} {
		t.Run(alpn, func(t *testing.T) { checkPacketRotation(t, alpn) })
	}
}

func checkPacketRotation(t *testing.T, alpn string) {
	p := newPacketUpPeer(t, alpn)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	guard := new(packetUpCounter)
	old := p.start(t, guard)
	c := p.dial(t, ctx, old)
	// Первое обращение — загрузка. Второй запрос исчерпывает лимит
	// XMUX и вынуждает отправителя выбрать другое соединение.
	initial := guard.calls.Load()
	p.echo(t, c, 1)
	if initial == 0 || guard.calls.Load() <= initial {
		t.Fatal("отправка не сменила клиент XMUX")
	}
	p.echo(t, c, 2)
	sockets := snapshotTransportSockets(t, activeTransport.Load(), alpn == "h3")
	if len(sockets) < 2 {
		t.Fatal("не найдены оба соединения для приёма и отправки")
	}
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
	for _, socket := range sockets {
		if err := socket.Control(func(uintptr) {}); err == nil {
			t.Fatal("сокет packet-up остался открыт после Stop")
		}
	}
	next := new(packetUpCounter)
	stream := p.start(t, next)
	current := p.dial(t, ctx, stream)
	p.echo(t, current, 3)
	calls := next.calls.Load()
	if _, err := c.Write([]byte{9}); err == nil {
		t.Fatal("прежний поток допускает запись")
	}
	if late, err := internet.Dial(ctx, p.dest, old); late != nil || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("запоздалое подключение: %v", err)
	}
	if next.calls.Load() != calls {
		t.Fatal("старое подключение попало к новому защитнику")
	}
	p.echo(t, current, 4)
}

func TestXHTTPPacketRefusedRotation(t *testing.T) {
	for _, alpn := range []string{"h2", "h3"} {
		t.Run(alpn, func(t *testing.T) {
			p := newPacketUpPeer(t, alpn)
			guard := &packetUpCounter{refused: make(chan struct{})}
			c := p.dial(t, t.Context(), p.start(t, guard))
			if guard.calls.Load() != 1 {
				t.Fatal("для загрузки ожидался один защищённый сокет")
			}
			if _, err := c.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			select {
			case <-guard.refused:
			case <-time.After(5 * time.Second):
				t.Fatal("не запрошена защита второго сокета")
			}
			if err := Stop(); err != nil {
				t.Fatal(err)
			}
			if p.received.Load() != 0 {
				t.Fatal("POST доставлен вопреки отказу защиты")
			}
		})
	}
}
