//go:build linux

package bridge

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/routing"
	"golang.org/x/sys/unix"
)

// Only the server knows the actual destinations. A direct dial to the
// requested port cannot produce the expected, destination-specific reply.
func TestTLSProxyPayload(t *testing.T) {
	testTLSPayload(t, "raw", `"network":"raw"`, "")
}

// Настройки для проверки передачи и для воспроизведения позднего dial.
// Оба стенда добавляют собственные сертификаты и временные порты.
func sessionTransportSettings(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("../../../tests/data/network/xray-transport-session.json")
	if err != nil {
		t.Fatal(err)
	}
	var inputs map[string]json.RawMessage
	if err := json.Unmarshal(data, &inputs); err != nil {
		t.Fatal(err)
	}
	raw := inputs[name]
	if len(raw) < 3 || raw[0] != '{' {
		t.Fatalf("в корпусе нет настроек %s", name)
	}
	return string(raw[1 : len(raw)-1])
}

func TestTLSTransportPayload(t *testing.T) {
	for _, transport := range []struct{ name, config string }{
		{"ws", `"network":"ws","wsSettings":{"host":"payload.example.test","path":"/payload"}`},
		{"httpupgrade", `"network":"httpupgrade","httpupgradeSettings":{"host":"payload.example.test","path":"/payload"}`},
		{"grpc", sessionTransportSettings(t, "grpc")},
		{"xhttp", sessionTransportSettings(t, "xhttp")},
	} {
		t.Run(transport.name, func(t *testing.T) { testTLSPayload(t, transport.name, transport.config, "") })
	}
}

// Include the specific HTTP/3 outer transport: the inner application
// HTTP/3 exchanges alone do not prove ownership of the outer UDP socket.
func TestXHTTPPayload(t *testing.T) {
	for _, tc := range []struct{ version, mode string }{
		{"h2", "auto"}, {"h2", "packet-up"}, {"h2", "stream-up"}, {"h3", "stream-one"}, {"h3", "packet-up"},
	} {
		t.Run(tc.version+"-"+tc.mode, func(t *testing.T) {
			stream := fmt.Sprintf(`"network":"xhttp","xhttpSettings":{"host":"payload.example.test","path":"/payload","mode":%q}`, tc.mode)
			testTLSPayload(t, "xhttp", stream, tc.version)
		})
	}
}

func testTLSPayload(t *testing.T, network, transport, version string) {
	alpn := ""
	if version != "" {
		alpn = fmt.Sprintf(`"alpn":[%q],`, version)
	}
	setup(t)
	armSockets(nil)
	t.Cleanup(disarmSockets)
	const name = "payload.example.test"
	cert, key := loopbackTLSCertificate(t, name)
	for _, proto := range []string{"vmess", "trojan", "vless"} {
		t.Run(proto, func(t *testing.T) {
			field := "id"
			if proto == "trojan" {
				field = "password"
			}
			serverExtra := ""
			if proto == "vless" {
				serverExtra = `,"decryption":"none"`
			}
			const credential = "00000000-0000-4000-8000-000000000022"
			port, check := startPayloadServer(t, fmt.Sprintf(`"protocol":%q,"settings":{"clients":[{%q:%q}]%s},
     "streamSettings":{%s,"security":"tls","tlsSettings":{%s"certificates":[{"certificateFile":%q,"keyFile":%q,"oneTimeLoading":true}]}}`, proto, field, credential, serverExtra, transport, alpn, cert, key))
			if network == "grpc" {
				waitGRPCListener(t, port)
			}
			cases := []struct {
				label, secret, sni string
				protect, ok        bool
			}{
				{"valid", credential, name, true, true},
				{"protection-refused", credential, name, false, false},
				{"wrong-credential", "00000000-0000-4000-8000-000000000033", name, true, false},
				{"wrong-name", credential, "other.example.test", true, false},
			}
			if version != "" || (network != "raw" && proto != "vless") {
				cases = cases[:1]
			}
			for _, tc := range cases {
				t.Run(tc.label, func(t *testing.T) {
					extra := ""
					if proto == "vmess" {
						extra = `,"security":"auto"`
					} else if proto == "vless" {
						extra = `,"encryption":"none"`
					}
					config := []byte(fmt.Sprintf(`{
       "log":{"loglevel":"none"},"stats":{},
       "policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
       "outbounds":[{"tag":"proxy","protocol":%q,"settings":{"address":"127.0.0.1","port":%d,%q:%q%s},
       "streamSettings":{%s,"security":"tls","tlsSettings":{%s"serverName":%q,"certificates":[{"usage":"verify","certificateFile":%q}]}}}]
     }`, proto, port, field, tc.secret, extra, transport, alpn, tc.sni, cert))
					var sockets []syscall.RawConn
					// Registered first so the payload fixture stops the client
					// before this assertion, leaving the server running.
					t.Cleanup(func() {
						for _, socket := range sockets {
							if err := socket.Control(func(uintptr) {}); err == nil {
								t.Error("outer transport socket still live after Stop")
							}
						}
					})
					check(t, config, tc.protect, tc.ok)
					if network != "raw" {
						owner := activeTransport.Load()
						if owner == nil {
							t.Fatal("missing transport owner")
						}
						if tc.ok {
							sockets = snapshotTransportSockets(t, owner, version == "h3")
							if len(sockets) == 0 && (network == "xhttp" || network == "grpc") {
								t.Fatal("no pooled outer socket to check before Stop")
							}
						}
					}
				})
			}
		})
	}
}

// В закреплённом Xray grpc.Listen возвращает управление до привязки
// порта в отдельной горутине. Ждём её отдельно от измерения обмена,
// в том числе после сигнала Start от сервера в другом процессе.
func waitGRPCListener(t *testing.T, port int) {
	t.Helper()
	address := fmt.Sprintf("127.0.0.1:%d", port)
	start := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var dialer net.Dialer
	for attempts := 1; ; attempts++ {
		c, err := dialer.DialContext(ctx, "tcp4", address)
		if err == nil {
			_ = c.Close()
			if attempts > 1 {
				t.Logf("порт gRPC готов за %v, попыток %d", time.Since(start), attempts)
			}
			return
		}
		if !errors.Is(err, syscall.ECONNREFUSED) || ctx.Err() != nil {
			t.Fatalf("порт gRPC недоступен через %v: %v", time.Since(start), err)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestShadowsocksProxyPayload(t *testing.T) {
	setup(t)
	armSockets(nil)
	t.Cleanup(disarmSockets)
	for _, method := range []struct {
		name     string
		keyBytes int
	}{
		{"aes-128-gcm", 0}, {"aes-256-gcm", 0}, {"chacha20-ietf-poly1305", 0},
		{"2022-blake3-aes-128-gcm", 16}, {"2022-blake3-aes-256-gcm", 32},
		{"2022-blake3-chacha20-poly1305", 32},
	} {
		t.Run(method.name, func(t *testing.T) {
			good, bad := "classic:test-password", "classic:wrong-password"
			if method.keyBytes != 0 {
				good = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, method.keyBytes))
				bad = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, method.keyBytes))
			}
			port, check := startPayloadServerFor(t, fmt.Sprintf(`"protocol":"shadowsocks",
                "settings":{"method":%q,"password":%q,"network":"tcp,udp"}`, method.name, good), dualStackShadowsocks, 4*time.Second)
			for _, tc := range []struct {
				label, password string
				protect, ok     bool
			}{
				{"valid", good, true, true},
				{"protection-refused", good, false, false},
				{"wrong-credential", bad, true, false},
			} {
				t.Run(tc.label, func(t *testing.T) {
					config := []byte(fmt.Sprintf(`{
                        "log":{"loglevel":"none"},"stats":{},
                        "policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
                        "outbounds":[{"tag":"proxy","protocol":"shadowsocks","settings":{
                        "address":"127.0.0.1","port":%d,"method":%q,"password":%q}}]
                    }`, port, method.name, tc.password))
					check(t, config, tc.protect, tc.ok)
				})
			}
		})
	}
}

type payloadCheck func(t *testing.T, config []byte, protect, ok bool)

// Сервер стенда выбирает перенаправление freedom при первом пакете
// с адреса и порта клиента. Если Linux выдаст тот же порт для новой
// цели, даже запрос HTTP/3 может попасть к старому DNS-ответчику.
// Только в тесте удерживаем порт копией дескриптора до конца обменов.
type shadowPortKeeper struct {
	Protector
	t *testing.T
}

func (k shadowPortKeeper) Protect(fd int) bool {
	if !k.Protector.Protect(fd) {
		return false
	}
	kind, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil {
		k.t.Errorf("тип сокета стенда Shadowsocks: %v", err)
		return false
	}
	if kind == unix.SOCK_DGRAM {
		dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			k.t.Errorf("резервирование порта Shadowsocks: %v", err)
			return false
		}
		k.t.Cleanup(func() {
			if err := unix.Close(dup); err != nil {
				k.t.Error(err)
			}
		})
	}
	return true
}

func TestShadowsocksUDPPortReuse(t *testing.T) {
	raw, err := os.ReadFile("../../../tests/data/network/shadowsocks-udp-reuse.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Network, Listen string }
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) != 2 {
		t.Fatalf("ожидались адреса UDP для двух семейств: %v", err)
	}
	for _, tc := range cases {
		var address string
		// Вторая цель пробует занять исходный порт первой сразу
		// после закрытия сокета Xray, пока сервер помнит маршрут.
		if !t.Run(tc.Network, func(t *testing.T) {
			guard := shadowPortKeeper{Protector: allowAll{}, t: t}
			lc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
				return raw.Control(func(fd uintptr) {
					if !guard.Protect(int(fd)) {
						t.Error("отказ защиты порта стенда")
					}
				})
			}}
			first, err := lc.ListenPacket(t.Context(), tc.Network, tc.Listen)
			if err != nil {
				t.Fatal(err)
			}
			address = first.LocalAddr().String()
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
			second, err := net.ListenPacket(tc.Network, address)
			if err == nil {
				second.Close()
				t.Fatal("порт прежней цели выдан повторно")
			}
			if !errors.Is(err, syscall.EADDRINUSE) {
				t.Fatal(err)
			}
		}) {
			continue
		}
		// После Cleanup порт должен освободиться.
		fresh, err := net.ListenPacket(tc.Network, address)
		if err != nil {
			t.Fatal(err)
		}
		fresh.Close()
	}
}

func startPayloadServer(t *testing.T, inbound string) (int, payloadCheck) {
	t.Helper()
	return startPayloadServerFor(t, inbound, dualStackTCPUDP, 4*time.Second)
}

func startPayloadServerFor(t *testing.T, inbound string, mode payloadMode, timeout time.Duration) (int, payloadCheck) {
	t.Helper()
	port, check := payloadMatrix(t, "127.0.0.1", inbound, mode, timeout)
	return port, func(t *testing.T, config []byte, protect, ok bool) {
		t.Helper()
		check(t, startPinnedPayload(t, config, port, protect, mode == dualStackShadowsocks && ok), ok)
	}
}

func startPinnedPayload(t *testing.T, config []byte, port int, protect, keepPort bool) payloadClient {
	t.Helper()
	protector := &recorder{allow: protect, fds: make(chan int, 32)}
	var guard Protector = protector
	if keepPort {
		guard = shadowPortKeeper{Protector: protector, t: t}
	}
	if err := Start(config, NoTun, guard); err != nil {
		t.Fatal(err)
	}
	managed := activeTransport.Load() != nil
	t.Cleanup(func() {
		if err := Stop(); err != nil {
			t.Error(err)
		}
		if len(protector.fds) == 0 {
			t.Error("нет вызова защиты сокетов")
		}
		if managed {
			sockets := len(protector.fds)
			for range sockets {
				fd := <-protector.fds
				if addr, err := unix.Getpeername(fd); err == nil {
					if ip, ok := addr.(*unix.SockaddrInet4); ok && ip.Port == port {
						t.Errorf("socket to test server still connected after Stop (fd=%d)", fd)
					}
				}
			}
		}

		armSockets(nil)
	})

	return pinnedPayloadClient()
}

func pinnedPayloadClient() payloadClient {
	generation := DNSProbeGeneration()
	client := current
	return payloadClient{
		instance: client,
		probeDNS: func(target string, timeout time.Duration) ProbeResult {
			return ProbeDNSForGeneration(generation, target, timeout)
		},
		checkHTTP3: func(t *testing.T, target *h3PayloadTarget, dest xnet.Destination) {
			d := client.GetFeature(routing.DispatcherType()).(routing.Dispatcher)
			target.check(t, d, dest)
		},
	}
}
