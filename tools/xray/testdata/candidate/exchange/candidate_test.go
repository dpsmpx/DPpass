//go:build linux

package bridge

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
)

// Проверяем вызов контроллера и его отказ в ядре. Здесь нет Android
// VpnService.protect, TUN и системного перехвата трафика.
type socketPolicy struct {
	network, address string
	deny             bool
}
type socketGuard struct {
	sockets    chan syscall.RawConn
	policy     atomic.Pointer[socketPolicy]
	unexpected atomic.Bool
	rotation   atomic.Pointer[packetUpCounter]
}

func (g *socketGuard) control(network, address string, socket syscall.RawConn) error {
	policy := g.policy.Load()
	if policy == nil || !strings.HasPrefix(network, policy.network) || address != policy.address {
		g.unexpected.Store(true)
		return errors.New("неожиданный внешний маршрут")
	}
	select {
	case g.sockets <- socket:
	default:
		g.unexpected.Store(true)
		return errors.New("слишком много внешних сокетов")
	}

	return nil
}

func (g *socketGuard) Protect(fd int) bool {
	// Контроллер должен получить ещё не привязанный IP-сокет.
	addr, err := unix.Getsockname(fd)
	if err != nil {
		g.unexpected.Store(true)
		return false
	}
	switch a := addr.(type) {
	case *unix.SockaddrInet4:
		if a.Port != 0 {
			g.unexpected.Store(true)
			return false
		}
	case *unix.SockaddrInet6:
		if a.Port != 0 {
			g.unexpected.Store(true)
			return false
		}
	default:
		g.unexpected.Store(true)
		return false
	}
	p := g.policy.Load()
	if counter := g.rotation.Load(); counter != nil && !counter.Protect(fd) {
		return false
	}
	return p != nil && !p.deny
}

func installCandidateGuard(t *testing.T, g *socketGuard) {
	t.Helper()
	guardMu.Lock()
	guard = g
	guardMu.Unlock()
	t.Cleanup(func() {
		guardMu.Lock()
		guard = denyAll{}
		guardMu.Unlock()
	})
	if err := installProtectedDialer(func() { internet.UseAlternativeSystemDialer(transportDialer{&internet.DefaultSystemDialer{}}) }); err != nil {
		t.Fatal(err)
	}
}

func TestCandidateOutbounds(t *testing.T) {
	guard := &socketGuard{sockets: make(chan syscall.RawConn, 32)}
	if err := internet.RegisterDialerController(guard.control); err != nil {
		t.Fatal(err)
	}
	installCandidateGuard(t, guard)
	t.Run("Hysteria", func(t *testing.T) { testHysteriaClients(t, guard) })
	t.Run("transport", func(t *testing.T) { testCandidateTransports(t, guard) })
	t.Run("raw-TLS", func(t *testing.T) { testRawTLSHandshakes(t, guard.sockets, guard.startRaw) })
	t.Run("raw-REALITY", func(t *testing.T) { testRawRealityHandshakes(t, guard.sockets, guard.startRaw) })
	t.Run("HTTPS", func(t *testing.T) { testCandidateHTTPS(t, guard) })
	for _, tc := range []struct {
		name      string
		remoteDNS bool
	}{{"SOCKS4", false}, {"SOCKS4a", true}} {
		t.Run(tc.name, func(t *testing.T) { testCandidateSocks4(t, tc.remoteDNS, guard) })
	}
	for _, tc := range []struct {
		name      string
		connected bool
	}{{"handshake", false}, {"connected", true}} {
		t.Run("SOCKS4-stop/"+tc.name, func(t *testing.T) {
			listener, config := listenSocks4(t)
			inst, stop := guard.start(t, string(config), socketPolicy{"tcp", listener.Addr().String(), false})
			openSocks4Stream(t, listener, inst, tc.connected)
			stop()
		})
	}
	t.Run("local-route", func(t *testing.T) { testCandidateLocal(t, guard) })
	t.Run("worker", func(t *testing.T) { testCandidateWorker(t) })
	t.Run("mixed-dns", func(t *testing.T) { testCandidateMixedDNS(t, guard) })
	t.Run("pending-dns", func(t *testing.T) { testCandidatePendingDNS(t, guard) })
	for _, tc := range []struct{ loopback, prefix string }{{"127.0.0.1:0", "127.0.0.1/32"}, {"[::1]:0", "::1/128"}} {
		targets := loopbackEchoTargets(t, tc.loopback)
		for i, network := range []string{"tcp", "udp"} {
			t.Run("dispatch/"+tc.loopback+"/"+network, func(t *testing.T) {
				testCandidateDispatch(t, guard, network, targets[i], tc.prefix)
			})
		}
	}
	if guard.unexpected.Load() {
		t.Fatal("контроллер обнаружил посторонний внешний маршрут или лишние сокеты")
	}
}

func testCandidateSocks4(t *testing.T, remoteDNS bool, guard *socketGuard) {
	peer := serveSocks4Echo(t, remoteDNS, "socks4-echo.json")
	for _, tc := range []struct {
		label string
		allow bool
	}{{"allowed", true}, {"denied", false}, {"restart", true}} {
		t.Run(tc.label, func(t *testing.T) {
			before := peer.accepted.Load()
			inst, _ := guard.start(t, string(peer.config), socketPolicy{"tcp", peer.address, !tc.allow})
			for _, target := range peer.unsupported {
				if err := exchangeCoreEchoSizes(inst, target, peer.sizes); err == nil {
					t.Fatal("принята неподдержанная цель")
				}
			}
			if len(guard.sockets) != 0 || peer.accepted.Load() != before {
				t.Fatal("попытка подключения для неподдержанной цели")
			}
			err := exchangeCoreEchoSizes(inst, peer.target, peer.sizes)
			if (err == nil) != tc.allow {
				t.Fatalf("ожидался ответ %t, ошибка %v", tc.allow, err)
			}
			want := int64(0)
			if tc.allow {
				want = peer.payloadBytes
				before++
			}
			if len(guard.sockets) != 1 || peer.accepted.Load() != before {
				t.Fatal("неожиданное число TCP-соединений")
			}
			waitSocks4Traffic(t, want, func() (int64, int64) { return candidateTraffic(t, inst) })
		})
	}
}

func candidateTraffic(t *testing.T, instance *core.Instance) (int64, int64) {
	t.Helper()
	up, down := instance.Stats.GetCounter(uplinkCounter), instance.Stats.GetCounter(downlinkCounter)
	if up == nil || down == nil {
		t.Fatal("нет счётчиков proxy")
	}
	return up.Value(), down.Value()
}

func candidateConfig(config string) (*core.Config, error) {
	return candidateSessionConfig(config, false)
}

func candidateSessionConfig(config string, worker bool) (*core.Config, error) {
	jc, err := serial.DecodeJSONConfig(strings.NewReader(config))
	if err != nil {
		return nil, err
	}
	if err := checkConfigInput(jc); err != nil {
		return nil, err
	}
	if worker {
		if err := checkWorkerInput(jc); err != nil {
			return nil, err
		}
	}
	settings, err := prepareProxySettings(jc)
	if err != nil {
		return nil, err
	}
	return buildProxyConfig(jc, settings)
}

func (g *socketGuard) start(t *testing.T, config string, policy socketPolicy) (*core.Instance, func()) {
	t.Helper()
	return g.startSession(t, config, policy, false)
}

func (g *socketGuard) startSession(t *testing.T, config string, policy socketPolicy, local bool) (*core.Instance, func()) {
	t.Helper()
	return g.openSession(t, config, policy, local, true)
}

func (g *socketGuard) openSession(t *testing.T, config string, policy socketPolicy, local, wantSocket bool) (*core.Instance, func()) {
	t.Helper()
	g.policy.Store(&policy)
	t.Cleanup(func() { g.policy.Store(nil) })
	sockets := g.sockets
	pb, err := candidateConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := newCandidateSession(t.Context(), pb, local)
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			defer g.policy.Store(nil)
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
			if activeTransport.Load() != nil {
				t.Fatal("не завершено владение транспортом")
			}
			if (len(sockets) > 0) != wantSocket {
				t.Errorf("ожидалось открытие сокета %t, открыто %d", wantSocket, len(sockets))
			}
			for len(sockets) > 0 {
				if (<-sockets).Control(func(uintptr) {}) == nil {
					t.Error("после Close остаётся открытым внешний сокет")
				}
			}
		})
	}
	t.Cleanup(stop)
	if len(sockets) != 0 {
		t.Fatal("создание ядра открыло внешний сокет")
	}
	if up, down := candidateTraffic(t, instance); up != 0 || down != 0 {
		t.Fatal("счётчики перенесены из предыдущего сеанса")
	}
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	return instance, stop
}
