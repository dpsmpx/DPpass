//go:build linux

package bridge

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Use the supplied sockets so the WireGuard targets live exclusively
// in the peer's userspace network. Hysteria uses loopback sockets.
func serveProxyDNS(t *testing.T, tcp net.Listener, udp net.PacketConn, handler dns.Handler) []string {
	t.Helper()
	for _, srv := range []*dns.Server{{Listener: tcp}, {PacketConn: udp}} {
		srv.Handler = handler
		ready := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(ready) }
		done := make(chan error, 1)
		go func() { done <- srv.ActivateAndServe() }()
		select {
		case <-ready:
		case err := <-done:
			t.Fatalf("cannot start proxy DNS fixture: %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("proxy DNS fixture did not start")
		}
		t.Cleanup(func() {
			if err := srv.Shutdown(); err != nil {
				t.Error(err)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(2 * time.Second):
				t.Error("proxy DNS fixture did not stop")
			}
		})
	}
	return []string{"tcp://" + tcp.Addr().String(), "udp://" + udp.LocalAddr().String()}
}

func checkProxyDNS(t *testing.T, targets []string, allowed bool) {
	t.Helper()
	want := ProbeUnreachable
	if allowed {
		want = ProbeOK
	}
	generation := DNSProbeGeneration()
	var wg sync.WaitGroup
	for _, target := range targets {
		wg.Go(func() {
			r := ProbeDNSForGeneration(generation, target, 3*time.Second)
			if r.Outcome != want || (r.Received > 0) != allowed {
				t.Errorf("DNS %s: got %v, want outcome %d", target, r, want)
			}
		})
	}
	wg.Wait()
}
