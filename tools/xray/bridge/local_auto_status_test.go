//go:build linux

package bridge

import (
	"strings"
	"testing"

	"github.com/dpsmpx/dppass/tools/xray/localdpi"
)

func TestLocalAutoStatusOnlyIncludesCurrentAdmittedObservations(t *testing.T) {
	a := newAdaptiveSelector(socketCapabilities)
	pick := a.chooseSocketLive("private.example.test", localdpi.TLS)
	a.observeSocketEvidence(pick, localdpi.SocketDownstream(1024))
	next := a.chooseSocketLive("http:other.example.test", localdpi.HTTP)
	a.observeSocketEvidence(next, localdpi.SocketFirstReplyTimeout(true, false, 0))

	wire := string(a.localAutoStatus())
	if !strings.HasPrefix(wire, "1\t1\n") || !strings.Contains(wire, "\n1\tpass\t1\t0\n") ||
		!strings.Contains(wire, "\n2\tpass\t0\t1\n") || strings.Contains(wire, "example") {
		t.Fatal("wrong transport counts or leaked destination", wire)
	}

	a.mu.Lock()
	a.resetLocked()
	a.mu.Unlock()
	a.observeSocketEvidence(pick, localdpi.SocketDownstream(1024))
	wire = string(a.localAutoStatus())
	if !strings.HasPrefix(wire, "1\t2\n") || !strings.Contains(wire, "\n1\tpass\t0\t0\n") ||
		!strings.Contains(wire, "\n2\tpass\t0\t0\n") {
		t.Fatal("previous generation contributed observations", wire)
	}
}
