//go:build linux

package bridge

import (
	"sync"
	"testing"
	"time"
)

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
