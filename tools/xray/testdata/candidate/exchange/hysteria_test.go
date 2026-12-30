//go:build linux

package bridge

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	hy "github.com/apernet/hysteria/core/v2/server"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/core/runtime"
)

func testHysteriaClients(t *testing.T, guard *socketGuard) {
	// Два самоподписанных сертификата с одним именем и разными ключами.
	// Только первый есть среди доверенных корней процесса.
	var certs [2]tls.Certificate
	for i := range certs {
		certFile, keyFile := loopbackTLSCertificate(t, hysteriaTestName)
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			t.Fatal(err)
		}
		certs[i] = cert
		if i == 0 {
			t.Setenv("SSL_CERT_FILE", certFile)
			t.Setenv("SSL_CERT_DIR", t.TempDir())
		}
	}
	for _, protocol := range []string{"hysteria", upstreamHysteriaProtocol} {
		for _, host := range []string{"127.0.0.1", "::1"} {
			t.Run(protocol+"/"+host, func(t *testing.T) {
				testCandidateHysteria(t, protocol, host, guard, certs)
			})
		}
	}
}

func serveCandidateHysteria(t *testing.T, loopback string, cert tls.Certificate, auth *hysteriaTestAuthenticator) string {
	t.Helper()
	packet, err := net.ListenPacket("udp", loopback)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = packet.Close() })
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
	return fmt.Sprint(packet.LocalAddr().(*net.UDPAddr).Port)
}

func testCandidateHysteria(t *testing.T, protocol, host string, guard *socketGuard, certs [2]tls.Certificate) {
	loopback := net.JoinHostPort(host, "0")
	targets := loopbackEchoTargets(t, loopback)
	dnsTargets, auth := serveHysteriaDNS(t, loopback)
	port := serveCandidateHysteria(t, loopback, certs[0], auth)
	untrusted := serveCandidateHysteria(t, loopback, certs[1], auth)
	// Обычный трафик к обоим адресатам DNS блокируется. Только D-32
	// задаёт принудительный proxy, что подтверждает сам сервер Hysteria.
	routes := fmt.Sprintf(`"routing":{"rules":[
		{"type":"field","network":"tcp","port":%d,"outboundTag":"block"},
		{"type":"field","network":"udp","port":%d,"outboundTag":"block"},
		{"type":"field","network":"tcp,udp","outboundTag":"proxy"}
	]},"outbounds":[{"tag":"block","protocol":"blackhole"},`, netip.MustParseAddrPort(auth.watchTCP).Port(), netip.MustParseAddrPort(auth.watchUDP).Port())
	for _, tc := range []struct {
		label, port, password, name string
		wantEcho, wantRefusal       bool
	}{
		{"trusted", port, hysteriaTestAuth, hysteriaTestName, true, false},
		{"wrong-name", port, hysteriaTestAuth, "other.example.test", false, false},
		{"untrusted", untrusted, hysteriaTestAuth, hysteriaTestName, false, false},
		{"wrong-auth", port, hysteriaTestAuth + "x", hysteriaTestName, false, true},
		{"denied", port, hysteriaTestAuth, hysteriaTestName, false, false},
		{"restart", port, hysteriaTestAuth, hysteriaTestName, true, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			accepted, refused := auth.accepted.Load(), auth.refused.Load()
			config := hysteriaTestConfig(protocol, host, tc.port, tc.password, tc.name)
			config = strings.Replace(config, `"outbounds":[`, routes, 1)
			instance, stop := guard.start(t, config, socketPolicy{"udp", net.JoinHostPort(host, tc.port), tc.label == "denied"})
			if tc.wantEcho {
				for _, target := range dnsTargets {
					assertNormalRouteBlocked(t, instance, target)
				}
				if len(guard.sockets) != 0 {
					t.Fatal("заблокированный маршрут открыл сокет")
				}
			}
			for i, network := range []string{"tcp", "udp"} {
				dest, err := xnet.ParseDestination(network + ":" + targets[i])
				if err != nil {
					t.Fatal(err)
				}
				up, down := candidateTraffic(t, instance)
				err = exchangeCoreEchoSizes(instance, dest, []int{32, 512, 1200, 2048})
				if (err == nil) != tc.wantEcho {
					t.Fatalf("%s: ожидался ответ %t, ошибка %v", network, tc.wantEcho, err)
				}
				if tc.wantEcho {
					const bytes = 32 + 512 + 1200 + 2048
					assertTraffic(t, instance, network, up, down, bytes, bytes, protocol == upstreamHysteriaProtocol)
				}
			}
			for _, target := range dnsTargets {
				r := probeProxyDNS(instance, target, 3*time.Second)
				want := ProbeUnreachable
				if tc.wantEcho {
					want = ProbeOK
				}
				if r.Outcome != want || (r.Received > 0) != tc.wantEcho {
					t.Fatalf("DNS %s: %v, ожидался исход %d", target, r, want)
				}
			}
			if tc.wantEcho {
				h3 := newH3PayloadTarget(t, net.ParseIP(host))
				parent := runtime.ContextWithInstance(context.Background(), instance)
				inbound := session.ContextWithInbound(parent, &session.Inbound{Tag: "tun-in"})
				up, down := candidateTraffic(t, instance)
				h3.checkVia(t, inbound, h3.destination(), func(ctx context.Context, adapter *net.UDPConn) error {
					link := &buf.Link{Reader: buf.NewPacketReader(adapter), Writer: buf.NewWriter(adapter)}
					return instance.Dispatcher.DispatchLink(ctx, h3.destination(), link)
				})
				assertTraffic(t, instance, "HTTP/3", up, down, len(h3.upload), len(h3.download), false)
				if len(guard.sockets) != 1 {
					t.Errorf("ожидался один общий сокет, открыто %d", len(guard.sockets))
				}
				if protocol == "hysteria" {
					owner := activeTransport.Load()
					if owner == nil || len(snapshotTransportSockets(t, owner, true)) != 1 {
						t.Fatal("не учтён физический сокет Hysteria 2")
					}
				}
				closeDuringUDP(t, instance, targets[1], stop)
			}
			if (auth.accepted.Load() > accepted) != tc.wantEcho || (auth.refused.Load() > refused) != tc.wantRefusal {
				t.Error("неожиданный результат аутентификации на сервере")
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
		config := hysteriaTestConfig(protocol, host, port, hysteriaTestAuth, hysteriaTestName)
		var conn net.Conn
		t.Cleanup(func() {
			if conn != nil {
				_ = conn.Close()
			}
		})
		// Сначала закрываем ядро, пока запрос ещё ожидает TLS.
		instance, _ := guard.start(t, config, socketPolicy{"udp", silent.LocalAddr().String(), false})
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
		t.Errorf("сервер: сеансы %d, DNS TCP %d UDP %d, ожидалось по два", auth.accepted.Load(), auth.tcpHits.Load(), auth.udpHits.Load())
	}
}

func assertTraffic(t *testing.T, instance *core.Instance, label string, up, down int64, sent, received int, exact bool) {
	t.Helper()
	start := time.Now()
	u, d, ok := waitCandidateTraffic(int64(sent), int64(received), exact, func() (int64, int64) {
		u, d := candidateTraffic(t, instance)
		return u - up, d - down
	})
	if !ok {
		t.Errorf("%s: счётчики proxy %d/%d, полезные байты %d/%d, точное совпадение %t", label, u, d, sent, received, exact)
	} else if elapsed := time.Since(start); elapsed >= time.Millisecond {
		t.Logf("%s: счётчики proxy достигли %d/%d за %v", label, u, d, elapsed)
	}
}

// CounterConnection прибавляет байты после возврата Write. На loopback
// ответ уже может быть прочитан. Новых пакетов во время ожидания не шлём.
func waitCandidateTraffic(sent, received int64, exact bool, read func() (int64, int64)) (int64, int64, bool) {
	deadline := time.Now().Add(time.Second)
	var prevUp, prevDown int64
	for {
		u, d := read()
		if u < prevUp || d < prevDown || exact && (u > sent || d > received) {
			return u, d, false
		}
		if u >= sent && d >= received {
			return u, d, true
		}
		if !time.Now().Before(deadline) {
			return u, d, false
		}
		prevUp, prevDown = u, d
		time.Sleep(time.Millisecond)
	}
}

func TestCandidateTrafficSampling(t *testing.T) {
	for _, tc := range []struct {
		name        string
		first, next [2]int64
		exact, ok   bool
		wait        time.Duration
	}{
		{"delayed-write", [2]int64{1866, 4448}, [2]int64{3914, 4448}, false, true, time.Millisecond},
		{"delayed-downlink", [2]int64{3792, 1744}, [2]int64{3792, 3792}, true, true, time.Millisecond},
		{"overcount", [2]int64{3793, 1744}, [2]int64{3792, 3792}, true, false, 0},
		{"reset", [2]int64{1744, 3792}, [2]int64{3792, 0}, false, false, time.Millisecond},
		{"missing-byte", [2]int64{3791, 3792}, [2]int64{3791, 3792}, false, false, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				sample := tc.first
				_, _, ok := waitCandidateTraffic(3792, 3792, tc.exact, func() (int64, int64) {
					current := sample
					sample = tc.next
					return current[0], current[1]
				})
				if ok != tc.ok || time.Since(start) != tc.wait {
					t.Fatalf("результат %t, прошло %v", ok, time.Since(start))
				}
			})
		})
	}
}

func assertNormalRouteBlocked(t *testing.T, instance *core.Instance, target string) {
	t.Helper()
	dest, err := xnet.ParseDestination(strings.Replace(target, "://", ":", 1))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := core.Dial(ctx, instance, dest)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	query, _ := dnsQuery()
	if _, err := exchangePlainDNS(conn, dest.Network, query); err == nil {
		t.Fatal("получен ответ по заблокированному маршруту")
	}
	if ctx.Err() != nil {
		t.Fatal("вместо блокировки истекло время ожидания")
	}
}

// Останавливаем ядро, когда ассоциация уже передаёт данные. Ни отмена
// контекста, ни локальный Close не должны подменить остановку ядра.
func closeDuringUDP(t *testing.T, instance *core.Instance, target string, stop func()) {
	t.Helper()
	dest, err := xnet.ParseDestination("udp:" + target)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := core.Dial(context.Background(), instance, dest)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() {
		var response [2]byte
		for i := 0; ; i++ {
			if _, err := conn.Write([]byte{byte(i)}); err != nil {
				done <- err
				return
			}
			n, err := conn.Read(response[:])
			if err != nil {
				done <- err
				return
			}
			if n != 1 || response[0] != byte(i) {
				done <- nil
				return
			}
			if i == 0 {
				close(ready)
			}
		}
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("обмен UDP завершился до остановки: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("не начался обмен UDP")
	}
	stop()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("получена неверная датаграмма")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("обмен UDP не завершился после остановки ядра")
	}
}
