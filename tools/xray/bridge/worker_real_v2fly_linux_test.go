//go:build linux && !android && dppass_v2fly_fixture

package bridge

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

type realWorkerProtector struct {
	deny bool
	calls atomic.Int32
}

func (p *realWorkerProtector) Protect(int) bool {
	p.calls.Add(1)
	return !p.deny
}

func fixturePort(t *testing.T, name string) xnet.Port {
	t.Helper()
	p, err := strconv.ParseUint(os.Getenv(name), 10, 16)
	if err != nil || p == 0 {
		t.Fatal("invalid fixture port", name)
	}
	return xnet.Port(p)
}

func realWorkerExchange(t *testing.T, ctx context.Context, target xnet.Destination, data []byte) ([]byte, error) {
	t.Helper()
	mu.Lock()
	inst := current
	mu.Unlock()
	flow, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	conn, err := core.Dial(flow, inst, target)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(flow, func() { _ = conn.Close() })
	defer stop()
	n, err := conn.Write(data)
	if err != nil {
		return nil, err
	}
	if n != len(data) {
		return nil, io.ErrShortWrite
	}
	out := make([]byte, len(data))
	n, err = io.ReadFull(conn, out)
	return out[:n], err
}

// Invoked by the separate pinned V2Fly test binary, which owns all
// loopback server and echo sockets. No upstream V2Fly is linked here.
func TestWorkerOutboundRealV2Fly(t *testing.T) {
	setup(t)
	exe := os.Getenv("DPPASS_FIXTURE_WORKER")
	mode := os.Getenv("DPPASS_FIXTURE_MODE")
	baselineOnly := mode == "xray-denied" || mode == "xray-untrusted"
	if exe == "" || (mode != "trusted" && mode != "denied" && mode != "untrusted" && !baselineOnly) {
		t.Fatal("missing explicit fixture parameters")
	}
	tcp := xnet.TCPDestination(xnet.LocalHostIP, fixturePort(t, "DPPASS_FIXTURE_TCP_PORT"))
	udp := xnet.UDPDestination(xnet.LocalHostIP, fixturePort(t, "DPPASS_FIXTURE_UDP_PORT"))
	server := fixturePort(t, "DPPASS_FIXTURE_VM_PORT")
	payload := []byte(fmt.Sprintf(`{"address":"127.0.0.1","port":%d,"id":"00000000-0000-4000-8000-000000000001","server_name":"example.test","cipher":"aes-128-gcm"}`, server))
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
	var dnsHits atomic.Int32
	port := udpDNS(t, func(q []byte) []byte {
		dnsHits.Add(1)
		if len(q) != 17 {
			return nil
		}
		return answerTo(q)
	})
	target := fmt.Sprintf("udp://127.0.0.1:%d", port)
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
		hits := dnsHits.Load()
		if ProbeDNSForGeneration(previous, target, time.Second).Outcome != ProbeNotRunning || dnsHits.Load() != hits {
			t.Fatal("stale worker probe was admitted")
		}
		calls := p.calls.Load()
		probe := ProbeDNSForGeneration(generation, target, 3*time.Second)
		if mode == "trusted" {
			if probe.Outcome != ProbeOK || probe.Received <= 0 || dnsHits.Load() != hits+1 || p.calls.Load() <= calls {
				t.Fatal("missing protected DNS delivery", probe.Outcome, probe.Received)
			}
		} else if probe.Outcome != ProbeUnreachable || probe.Received != 0 || dnsHits.Load() != hits {
			t.Fatal("refused worker reached DNS", probe.Outcome)
		}
		previous = generation
		if err := Stop(); err != nil || Running() || worker.Running() {
			t.Fatal("real worker stop not confirmed", err)
		}
		if ProbeDNSForGeneration(generation, target, time.Second).Outcome != ProbeNotRunning {
			t.Fatal("stopped worker still admits DNS")
		}
		if _, _, ok := Traffic(); ok {
			t.Fatal("retired generation still publishes traffic")
		}
	}
	if mode == "trusted" {
		for _, baseline := range []bool{false,true} {
			checkRealTunAdmission(t, ctx, p, worker, payload, baseline, server, tcp, udp)
		}
	}
}

func fixtureXrayConfig(inbound string, server xnet.Port) []byte {
	// Only the fixture uses the process-local CA instead of Xray's
	// built-in roots. Keep certificate and hostname checks enabled.
	proxy := fmt.Sprintf(`"protocol":"vmess",
		"settings":{"address":"127.0.0.1","port":%d,"id":"00000000-0000-4000-8000-000000000001","security":"aes-128-gcm"},
		"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"example.test","useSystemCA":true}}`, server)
	return bytes.Replace(cfg(inbound), []byte(`"protocol": "freedom"`), []byte(proxy), 1)
}
