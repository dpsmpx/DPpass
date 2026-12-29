//go:build linux

package bridge

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	hy "github.com/apernet/hysteria/core/v2/server"
	"github.com/miekg/dns"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
)

func TestUpstreamHysteriaTCPAndUDP(t *testing.T) {
	testHysteriaTCPAndUDP(t, upstreamHysteriaProtocol)
}

func TestXrayHysteriaTCPAndUDP(t *testing.T) {
	testHysteriaTCPAndUDP(t, "hysteria")
}

func testHysteriaTCPAndUDP(t *testing.T, protocol string) {
	t.Helper()
	if os.Getenv("DPPASS_TEST_HYSTERIA_CLIENT") != "" {
		runHysteriaTestClient(t, protocol)
		return
	}
	clientTest := "^" + t.Name() + "$"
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
			tcp, err := net.Listen("tcp", loopback)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { tcp.Close() })
			udp, err := net.ListenPacket("udp", loopback)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { udp.Close() })
			dnsTargets := serveProxyDNS(t, tcp, udp, dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
				_ = w.WriteMsg(new(dns.Msg).SetReply(req))
			}))
			auth := &hysteriaTestAuthenticator{watchTCP: tcp.Addr().String(), watchUDP: udp.LocalAddr().String()}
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
			targets := loopbackEchoTargets(t, loopback)
			for _, tc := range []struct{ mode, roots string }{
				{"trusted", certFile}, {"wrong-auth", certFile}, {"wrong-name", certFile}, {"untrusted", t.TempDir() + "/absent.pem"},
			} {
				t.Run(tc.mode, func(t *testing.T) {
					before := auth.refused.Load()
					ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
					defer cancel()
					cmd := exec.CommandContext(ctx, os.Args[0], "-test.run="+clientTest, "-test.v")
					cmd.Env = append(os.Environ(),
						"DPPASS_TEST_HYSTERIA_CLIENT="+tc.mode,
						"DPPASS_TEST_HYSTERIA_DNS_TCP="+dnsTargets[0], "DPPASS_TEST_HYSTERIA_DNS_UDP="+dnsTargets[1],
						"DPPASS_TEST_HYSTERIA_PEER="+packet.LocalAddr().String(),
						"DPPASS_TEST_HYSTERIA_TCP="+targets[0], "DPPASS_TEST_HYSTERIA_UDP="+targets[1],
						"SSL_CERT_FILE="+tc.roots, "SSL_CERT_DIR="+t.TempDir(),
					)
					if output, err := cmd.CombinedOutput(); err != nil {
						t.Fatalf("клиент Hysteria 2: %v\n%s", err, output)
					}
					if (auth.refused.Load() > before) != (tc.mode == "wrong-auth") {
						t.Fatal("unexpected Hysteria authentication rejection count")
					}
				})
			}
			if auth.tcpHits.Load() != 2 || auth.udpHits.Load() != 2 {
				t.Fatalf("DNS requests at Hysteria peer: TCP %d UDP %d", auth.tcpHits.Load(), auth.udpHits.Load())
			}
			if got := auth.accepted.Load(); got != 2 {
				t.Fatalf("запросы аутентификации: %d, ожидалось два доверенных подключения", got)
			}
		})
	}
}

func TestHysteriaConfigValidation(t *testing.T) {
	setup(t)
	for _, protocol := range []string{"hysteria", upstreamHysteriaProtocol} {
		config := hysteriaTestConfig(protocol, "127.0.0.1", "443", hysteriaTestAuth, hysteriaTestName)
		if full, err := Validate([]byte(config)); !full || err != nil {
			t.Fatalf("%s: %v", protocol, err)
		}
		reject := func(invalid string) {
			t.Helper()
			_, err := Validate([]byte(invalid))
			if err == nil || kindOf(t, err) != KindConfig || strings.Contains(err.Error(), "synthetic") {
				t.Fatalf("%s: ожидался отказ без вывода пароля", protocol)
			}
		}
		for _, bad := range []string{"", `synthetic\u0000`, `synthetic\r`, `synthetic\n`, `synthetic\u007f`} {
			reject(strings.Replace(config, hysteriaTestAuth, bad, 1))
		}
		if protocol == "hysteria" {
			for _, bad := range []string{`"alpn":["h2"]`, `"alpn":["h3","h3"]`, `"fingerprint":"chrome"`} {
				reject(strings.Replace(config, `"useSystemCA":true`, bad, 1))
			}
			reject(strings.Replace(config, `"security":"tls"`, `"security":"none"`, 1))
		}
	}
}

// После Stop номер дескриптора может получить другой сокет.
func checkHysteriaSocketAfterStop(t *testing.T, protector *recorder) func() {
	t.Helper()
	if n := len(protector.fds); n != 1 {
		t.Fatalf("ожидался один защищённый QUIC-сокет, получено %d", n)
	}
	fd := <-protector.fds
	var socket syscall.Stat_t
	if err := syscall.Fstat(fd, &socket); err != nil {
		t.Fatal(err)
	}
	return func() {
		var after syscall.Stat_t
		if syscall.Fstat(fd, &after) == nil && after.Dev == socket.Dev && after.Ino == socket.Ino {
			t.Error("после Stop остаётся открытым внешний сокет Hysteria 2")
		}
	}
}

func runHysteriaTestClient(t *testing.T, protocol string) {
	t.Helper()
	setup(t)
	host, port, err := net.SplitHostPort(os.Getenv("DPPASS_TEST_HYSTERIA_PEER"))
	if err != nil {
		t.Fatal(err)
	}
	mode := os.Getenv("DPPASS_TEST_HYSTERIA_CLIENT")
	password, name := hysteriaTestAuth, hysteriaTestName
	if mode == "wrong-auth" {
		password = hysteriaTestAuth[:len(hysteriaTestAuth)-1] + "2"
	} else if mode == "wrong-name" {
		name = "other.example.test"
	}
	config := []byte(hysteriaTestConfig(protocol, host, port, password, name))
	cases := []struct {
		name        string
		allow, echo bool
	}{{mode, true, false}}
	if mode == "trusted" {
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
			var checkClosed func()
			t.Cleanup(func() {
				if err := Stop(); err != nil {
					t.Error(err)
				}
				if checkClosed != nil {
					checkClosed()
				}
			})
			for _, endpoint := range []string{
				"tcp:" + os.Getenv("DPPASS_TEST_HYSTERIA_TCP"), "udp:" + os.Getenv("DPPASS_TEST_HYSTERIA_UDP"),
			} {
				dest, err := xnet.ParseDestination(endpoint)
				if err != nil {
					t.Fatal(err)
				}
				if err := exchangeBridgeEcho(dest); (err == nil) != tc.echo {
					t.Fatalf("%s: ожидался ответ %v, ошибка %v", endpoint, tc.echo, err)
				}
			}
			checkProxyDNS(t, []string{os.Getenv("DPPASS_TEST_HYSTERIA_DNS_TCP"), os.Getenv("DPPASS_TEST_HYSTERIA_DNS_UDP")}, tc.echo)
			if tc.echo {
				if protocol == upstreamHysteriaProtocol {
					checkHysteriaUDPAssociation(t, host)
				}
				h3 := newH3PayloadTarget(t, net.ParseIP(host))
				up, down, _ := Traffic()
				h3.check(t, current.GetFeature(routing.DispatcherType()).(routing.Dispatcher), h3.destination())
				sent, received, ok := Traffic()
				if !ok || sent-up < int64(len(h3.upload)) || received-down < int64(len(h3.download)) {
					t.Fatalf("HTTP/3 payload missing from Hysteria counters: %d up, %d down", sent-up, received-down)
				}
			}
			if tc.echo {
				checkClosed = checkHysteriaSocketAfterStop(t, protector)
			} else if len(protector.fds) == 0 {
				t.Fatal("защита сокета не запрошена")
			}
			if up, down, _ := Traffic(); tc.echo && (up <= 0 || down <= 0) {
				t.Errorf("счётчики TCP/UDP: %d / %d", up, down)
			}
		})
	}
}

func exchangeBridgeEcho(target xnet.Destination) error {
	return exchangeBridgeEchoSizes(target, []int{32, 512, 1200, 2048})
}

func exchangeBridgeEchoSizes(target xnet.Destination, sizes []int) error {
	return exchangeCoreEchoSizes(current, target, sizes)
}

func TestUpstreamHysteriaStopDuringHandshake(t *testing.T) {
	testHysteriaStopDuringHandshake(t, upstreamHysteriaProtocol, false)
}

func TestXrayHysteriaStopDuringHandshake(t *testing.T) {
	t.Run("plain", func(t *testing.T) { testHysteriaStopDuringHandshake(t, "hysteria", false) })
	t.Run("salamander", func(t *testing.T) { testHysteriaStopDuringHandshake(t, "hysteria", true) })
}

func testHysteriaStopDuringHandshake(t *testing.T, protocol string, salamander bool) {
	setup(t)
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	port := fmt.Sprint(server.LocalAddr().(*net.UDPAddr).Port)
	config := hysteriaTestConfig(protocol, "127.0.0.1", port, hysteriaTestAuth, hysteriaTestName)
	if salamander {
		config = strings.Replace(config, `"tlsSettings":`,
			`"finalmask":{"udp":[{"type":"salamander","settings":{"password":"test"}}]},"tlsSettings":`, 1)
	}
	protector := &recorder{allow: true, fds: make(chan int, 8)}
	if err := Start([]byte(config), NoTun, protector); err != nil {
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
	checkClosed := checkHysteriaSocketAfterStop(t, protector)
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
	checkClosed()
}
