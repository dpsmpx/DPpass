//go:build linux

package bridge

import (
    "errors"
    "math"

    "github.com/dpsmpx/dppass/tools/xray/localdpi"
)

const portableContextMinObservations = 4
const portableContextMaxAgeMillis int64 = 7 * 24 * 60 * 60 * 1000

// Exact schema-1 layout mirrored by PortableContextPrior in Kotlin.
func portableContextAllowed(executor localdpi.ExecutorKind, context, offset int) bool {
    if context < 0 || context >= 9 || offset < 0 || offset >= 81 { return false }
    slot, term := offset/9, offset%9
    if term >= 4 && term <= 6 { return false }
    switch executor {
    case localdpi.VPNSocket:
        switch context%3 {
        case 0: return slot <= 5
        case 1: return slot >= 1 && slot <= 4
        default: return slot >= 6 && slot <= 8
        }
    case localdpi.RootSocket:
        return context%3 != 2 && (slot == 1 || slot == 8)
    default: return false
    }
}

func validatePortableContext(w *adaptiveNNWeights, executor localdpi.ExecutorKind) error {
    if w.PortableContextBias == nil && w.PortableContextTrainedMillis == nil { return nil }
    invalid := errors.New("invalid portable context residual")
    if (executor != localdpi.VPNSocket && executor != localdpi.RootSocket) ||
        adaptiveNNOutput != 9 || len(w.PortableContextBias) != 9 || len(w.PortableContextTrainedMillis) != 9 {
        return invalid
    }
    any := false
    for context, row := range w.PortableContextBias {
        stamp := w.PortableContextTrainedMillis[context]
        if len(row) != 81 || stamp < 0 { return invalid }
        nonzero := false
        for offset, weight := range row {
            if !validNNNumber(weight) || math.Abs(weight) > 1 ||
                weight != 0 && !portableContextAllowed(executor,context,offset) { return invalid }
            nonzero = nonzero || weight != 0
        }
        if nonzero != (stamp > 0) { return invalid }
        any = any || nonzero
    }
    if !any { return invalid }
    return nil
}

// Only scoring uses the prior; training gradients and exported local
// heads never directly copy it. Local counts are context-specific.
// Expiry and future timestamps suppress the residual on each scoring call.
func portableContextScore(w *adaptiveNNWeights, host string, idx int, quic bool, network int32, nowMillis int64) float64 {
    if len(w.PortableContextBias) == 0 || idx < 0 || idx >= adaptiveNNOutput { return 0 }
    context := nnContext(host,quic,network)
    stamp := w.PortableContextTrainedMillis[context]
    if w.ContextObservations[context] < portableContextMinObservations ||
        stamp <= 0 || nowMillis < stamp || nowMillis-stamp > portableContextMaxAgeMillis { return 0 }
    row := w.PortableContextBias[context]
    start := idx*(adaptiveNNInput+1)
    value := row[start]
    for i, feature := range nnFeatures(host,quic,network) { value += row[start+1+i]*feature }
    return value
}
