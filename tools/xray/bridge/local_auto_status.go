//go:build linux

package bridge

import (
	"fmt"
	"math"
	"strings"

	"github.com/dpsmpx/dppass/tools/xray/localdpi"
)

type localAutoCounts struct {
	delivered int64
	timedOut  int64
}

// Called only for admitted terminal socket evidence under the selector lock.
func (a *adaptiveSelector) recordLocalAutoLocked(flow localdpi.FlowIdentity, kind localdpi.EvidenceKind) {
	if a.observations == nil {
		a.observations = make(map[localdpi.Support]localAutoCounts)
	}
	key := localdpi.Support{Transport: flow.Transport, MethodID: flow.MethodID}
	counts := a.observations[key]
	switch kind {
	case localdpi.Downstream:
		if counts.delivered < math.MaxInt64 {
			counts.delivered++
		}
	case localdpi.FirstReplyTimeout:
		if counts.timedOut < math.MaxInt64 {
			counts.timedOut++
		}
	}
	a.observations[key] = counts
}

// LocalAutoStatus captures the current VpnService catalogue and observations
// atomically. Only registered transport/method IDs and counters cross JNI.
func LocalAutoStatus() []byte {
	return zapret2Auto.localAutoStatus()
}

func (a *adaptiveSelector) localAutoStatus() []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	var wire strings.Builder
	fmt.Fprintf(&wire, "1\t%d\n", a.generation)
	for _, transport := range []localdpi.Transport{localdpi.TLS, localdpi.HTTP, localdpi.QUIC} {
		for _, method := range a.candidates[transport] {
			c := a.observations[localdpi.Support{Transport: transport, MethodID: method}]
			fmt.Fprintf(&wire, "%d\t%s\t%d\t%d\n", transport, method, c.delivered, c.timedOut)
		}
	}
	return []byte(wire.String())
}
