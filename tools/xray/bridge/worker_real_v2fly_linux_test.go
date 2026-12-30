//go:build linux && !android && dppass_v2fly_fixture

package bridge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

type realWorkerProtector struct {
	deny  bool
	calls atomic.Int32
}

func (p *realWorkerProtector) Protect(int) bool {
	p.calls.Add(1)
	return !p.deny
}

func realWorkerExchange(t *testing.T, ctx context.Context, target xnet.Destination, data []byte) ([]byte, error) {
	t.Helper()
	mu.Lock()
	inst := current
	mu.Unlock()
	return exchangeWorkerPayload(t, ctx, inst, target, data)
}

// Invoked by the separate pinned V2Fly test binary, which owns all
// loopback server and echo sockets. No upstream V2Fly is linked here.
func TestWorkerOutboundRealV2Fly(t *testing.T) {
	setup(t)
	exe := os.Getenv("DPPASS_FIXTURE_WORKER")
	mode := os.Getenv("DPPASS_FIXTURE_MODE")
	if mode == "xray-untrusted" {
		watchRejectedVMessTLS(t)
	}
	baselineOnly := mode == "xray-denied" || mode == "xray-untrusted"
	if exe == "" || (mode != "trusted" && mode != "denied" && mode != "untrusted" && !baselineOnly) {
		t.Fatal("missing explicit fixture parameters")
	}
	host := os.Getenv("DPPASS_FIXTURE_SERVER_IP")
	if host != "127.0.0.1" && host != "::1" {
		t.Fatal("expected a loopback fixture server")
	}
	addr := xnet.ParseAddress(host)
	tcp := xnet.TCPDestination(addr, fixturePort(t, "DPPASS_FIXTURE_TCP_PORT"))
	udp := xnet.UDPDestination(addr, fixturePort(t, "DPPASS_FIXTURE_UDP_PORT"))
	server := xnet.TCPDestination(addr, fixturePort(t, "DPPASS_FIXTURE_VM_PORT"))
	payload := []byte(fmt.Sprintf(`{"address":%q,"port":%d,"id":"00000000-0000-4000-8000-000000000001","server_name":"example.test","cipher":"aes-128-gcm"}`, host, server.Port))
	worker, err := workerproc.NewProtectedWorkerSession(exe)
	if err != nil {
		t.Fatal(err)
	}
	p := &realWorkerProtector{deny: mode == "denied" || mode == "xray-denied"}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	generations := 1
	if mode == "trusted" {
		generations = 3
	}
	var previous int64
	resolver := newFixtureResolver(t, host)
	target := "udp://" + resolver.addr
	for i := 0; i < generations; i++ {
		before := p.calls.Load()
		// Same bridge, VMess server and resolver, switching only after Stop.
		// The middle generation must work without a worker process.
		baseline := baselineOnly || i == 1
		var startErr error
		if baseline {
			config := fixtureXrayConfig("", server)
			startErr = Start(config, NoTun, p)
		} else {
			start, cancelStart := context.WithTimeout(ctx, 5*time.Second)
			startErr = startWorkerCore(start, workerPlaceholder(), NoTun, p, worker, payload)
			cancelStart()
		}
		if startErr != nil || !Running() || worker.Running() == baseline {
			t.Fatal("unexpected comparison backend", i, startErr)
		}
		t.Logf("generation %d, V2Fly worker active: %t", i+1, !baseline)
		if up, down, ok := Traffic(); !ok || up != 0 || down != 0 {
			t.Fatal("counters leaked across generations", up, down, ok)
		}
		data := bytes.Repeat([]byte{0x19, 0x88, 0x37, 0x42}, 257)
		if mode != "trusted" {
			reply, err := realWorkerExchange(t, ctx, tcp, data)
			if err == nil || len(reply) != 0 || p.calls.Load() == before {
				t.Fatal("negative TCP fixture did not fail closed", len(reply), err)
			}
			reply, err = realWorkerExchange(t, ctx, udp, []byte{0x77})
			if err == nil || len(reply) != 0 {
				t.Fatal("negative UDP fixture did not fail closed", len(reply), err)
			}
		} else {
			want := int64(0)
			check := func(target xnet.Destination, data []byte) {
				t.Helper()
				reply, err := realWorkerExchange(t, ctx, target, data)
				expected := append([]byte(nil), data...)
				for j := range expected {
					expected[j] ^= 0x5a
				}
				if err != nil || !bytes.Equal(reply, expected) {
					t.Fatalf("real %v echo (%d bytes): %v", target.Network, len(data), err)
				}
				want += int64(len(data))
			}
			check(tcp, data)
			for _, size := range []int{1, 1200, workerproc.V2FlyMaxUDPData} {
				check(udp, bytes.Repeat([]byte{byte(size)}, size))
			}
			deadline := time.Now().Add(time.Second)
			for {
				up, down, ok := Traffic()
				// Worker counters measure payload. Xray also counts VMess
				// framing. The echo check above verifies every payload byte.
				if ok && ((baseline && up >= want && down >= want) || (up == want && down == want)) {
					t.Logf("payload=%d, outbound up=%d down=%d", want, up, down)
					break
				}
				if !ok || (!baseline && (up > want || down > want)) || time.Now().After(deadline) {
					t.Fatalf("real traffic accounting: up=%d down=%d want=%d", up, down, want)
				}
				time.Sleep(time.Millisecond)
			}
			if p.calls.Load() <= before {
				t.Fatal("no protected worker socket")
			}
		}
		// Match the Android startup check. A retired token must never
		// redirect a delayed probe into the next worker generation.
		generation := DNSProbeGeneration()
		if generation <= 0 || generation == previous {
			t.Fatal("missing fresh DNS generation")
		}
		hits := resolver.hits()
		if ProbeDNSForGeneration(previous, target, time.Second).Outcome != ProbeNotRunning || resolver.hits() != hits {
			t.Fatal("stale worker probe was admitted")
		}
		resolver.check(t, generation, p, mode == "trusted")
		previous = generation
		if err := Stop(); err != nil || Running() || worker.Running() {
			t.Fatal("real worker stop not confirmed", err)
		}
		hits = resolver.hits()
		if ProbeDNSForGeneration(generation, target, time.Second).Outcome != ProbeNotRunning || resolver.hits() != hits {
			t.Fatal("stopped worker still admits DNS")
		}
		if _, _, ok := Traffic(); ok {
			t.Fatal("retired generation still publishes traffic")
		}
	}
	if mode == "trusted" {
		for _, baseline := range []bool{false, true} {
			checkRealTunAdmission(t, ctx, p, worker, payload, baseline, server, tcp, udp)
		}
	}
}

// Этот тест запущен в отдельном процессе. Контроллер видит каждый
// физический сокет до connect, включая повторные попытки VMess.
func watchRejectedVMessTLS(t *testing.T) {
	t.Helper()
	var lock sync.Mutex
	var sockets []syscall.RawConn
	if err := internet.RegisterDialerController(func(_, _ string, raw syscall.RawConn) error {
		lock.Lock()
		sockets = append(sockets, raw)
		lock.Unlock()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		lock.Lock()
		defer lock.Unlock()
		open := 0
		for _, raw := range sockets {
			if raw.Control(func(uintptr) {}) == nil {
				open++
			}
		}
		if len(sockets) == 0 || open != 0 {
			t.Errorf("VMess после отказа TLS: открыто %d из %d сокетов", open, len(sockets))
		}
	})
}

func fixtureXrayConfig(inbound string, server xnet.Destination) []byte {
	// Only the fixture uses the process-local CA instead of Xray's
	// built-in roots. Keep certificate and hostname checks enabled.
	proxy := fmt.Sprintf(`"protocol":"vmess",
		"settings":{"address":%q,"port":%d,"id":"00000000-0000-4000-8000-000000000001","security":"aes-128-gcm"},
		"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"example.test","useSystemCA":true}}`, server.Address.IP().String(), server.Port)
	return bytes.Replace(cfg(inbound), []byte(`"protocol": "freedom"`), []byte(proxy), 1)
}

// Both transports listen at the same endpoint. An implicit TCP retry
// on TC, or an extra UDP query, changes the expected delivery counts.
type fixtureResolver struct {
	addr                  string
	udp, tcp              atomic.Int32
	truncated, incomplete atomic.Bool
}

func newFixtureResolver(t *testing.T, host string) *fixtureResolver {
	t.Helper()
	for range 5 {
		tcp, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
		if err != nil {
			t.Fatal(err)
		}
		udp, err := net.ListenPacket("udp", tcp.Addr().String())
		if err != nil {
			_ = tcp.Close()
			if !errors.Is(err, syscall.EADDRINUSE) {
				t.Fatal(err)
			}
			continue
		}
		r := &fixtureResolver{addr: tcp.Addr().String()}
		reply := func(count *atomic.Int32) func([]byte) []byte {
			return func(q []byte) []byte {
				count.Add(1)
				if len(q) != 17 {
					return nil
				}
				a := answerTo(q)
				if r.truncated.Load() {
					a[2] |= 2
				}
				if r.incomplete.Load() {
					a[7] = 1 // ANCOUNT=1 but no resource record follows.
				}
				return a
			}
		}
		serveProbeTCP(t, tcp, reply(&r.tcp))
		serveProbeUDP(t, udp, reply(&r.udp))
		return r
	}
	t.Fatal("could not bind TCP and UDP at one DNS endpoint")
	return nil
}

func (r *fixtureResolver) hits() [2]int32 {
	return [2]int32{r.udp.Load(), r.tcp.Load()}
}

func (r *fixtureResolver) check(t *testing.T, generation int64, p *realWorkerProtector, allowed bool) {
	t.Helper()
	check := func(scheme string, tc, incomplete bool) {
		t.Helper()
		r.truncated.Store(tc)
		r.incomplete.Store(incomplete)
		want := ProbeUnreachable
		hits := r.hits()
		if allowed {
			want = ProbeOK
			if incomplete {
				want = ProbeBadAnswer
			}
			if scheme == "udp" {
				hits[0]++
			} else {
				hits[1]++
			}
		}
		calls := p.calls.Load()
		result := ProbeDNSForGeneration(generation, scheme+"://"+r.addr, 3*time.Second)
		if result.Outcome != want || (result.Received > 0) != allowed || r.hits() != hits || (allowed && p.calls.Load() <= calls) {
			t.Fatalf("DNS %s tc=%t incomplete=%t: got %v, hits %v, want %d %v", scheme, tc, incomplete, result, r.hits(), want, hits)
		}
	}
	check("udp", false, false)
	if allowed {
		check("udp", true, false)
		check("udp", true, true)
		check("tcp", false, true)
	}
	check("tcp", false, false)
}
