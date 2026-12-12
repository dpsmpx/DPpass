//go:build linux

package bridge

import (
	"encoding/binary"
	"errors"
	"time"

	"github.com/dpsmpx/dppass/tools/xray/localdpi"
)

// RankRootSocketModel projects V5 onto the socket helper's two supported
// methods. Their separately learned logits are compared in each TCP context.
// Each network occupies two bits (TLS, HTTP), in OTHER/MOBILE/WIFI order.
// Untrained heads and ties keep the registered split-first policy.
func RankRootSocketModel(raw []byte) (byte, error) {
	w, err := parseExecutorAdaptiveNN(raw, localdpi.RootSocket)
	if err != nil {
		return 0, err
	}
	var preferPass byte
	nowMillis := time.Now().UnixMilli()
	for network := int32(0); network < 3; network++ {
		for _, host := range []string{"", "http:"} {
			context := nnContext(host, false, network)
			if w.ContextObservations[context] == 0 {
				continue
			}
			transport := nnHostTransport(host)
			split := localdpi.RootSocketNeuralIndex("split", transport)
			pass := localdpi.RootSocketNeuralIndex("pass", transport)
			if split < 0 || pass < 0 {
				continue
			}
			splitScore, _ := nnForwardWithKeys(w, host, split, false, network, nil)
			passScore, _ := nnForwardWithKeys(w, host, pass, false, network, nil)
			splitScore += portableContextScore(w, host, split, false, network, nowMillis)
			passScore += portableContextScore(w, host, pass, false, network, nowMillis)
			if splitScore < passScore {
				preferPass |= 1 << (network*2 + int32(transport-localdpi.TLS))
			}
		}
	}
	return preferPass, nil
}

// TrainRootSocketModel applies a bounded, non-persistent batch to the exact
// ROOT model passed by the app. The caller owns the epoch and disk commit.
// Each record is protocol, method (1=split, 2=pass), evidence kind
// (one byte each), and delivered size (eight bytes, BE). Only explicit first-reply timeouts
// may carry zero bytes.
// No destination features are present, so this updates contextual heads only.
func TrainRootSocketModel(raw []byte, network string, batch []byte) ([]byte, error) {
	const entrySize = 11
	if len(batch) == 0 || len(batch) > 128*entrySize || len(batch)%entrySize != 0 {
		return nil, errors.New("invalid ROOT socket observation batch")
	}
	n := adaptiveNeural{}
	switch network {
	case "OTHER":
	case "MOBILE":
		n.network = 1
	case "WIFI":
		n.network = 2
	default:
		return nil, errors.New("invalid ROOT socket network class")
	}
	w, err := parseExecutorAdaptiveNN(raw, localdpi.RootSocket)
	if err != nil {
		return nil, err
	}
	n.weights = w
	for len(batch) > 0 {
		var host string
		switch localdpi.Transport(batch[0]) {
		case localdpi.TLS:
		case localdpi.HTTP:
			host = "http:"
		default:
			return nil, errors.New("invalid ROOT socket observation transport")
		}
		var method string
		switch batch[1] {
		case 1: method = "split"
		case 2: method = "pass"
		default: return nil, errors.New("invalid ROOT socket observation method")
		}
		received := int64(binary.BigEndian.Uint64(batch[3:entrySize]))
		evidence := localdpi.Evidence{Kind: localdpi.EvidenceKind(batch[2]), Bytes: received}
		if !evidence.ValidSocketObservation() {
			return nil, errors.New("invalid ROOT socket evidence kind or downstream count")
		}
		index := localdpi.RootSocketNeuralIndex(method, localdpi.Transport(batch[0]))
		if index < 0 { return nil, errors.New("unregistered ROOT socket method") }
		n.learnObservationAtIndex(host, index, received, false)
		batch = batch[entrySize:]
	}
	snapshot := n.export()
	if n.dirty && snapshot == nil {
		return nil, errors.New("ROOT socket model exceeds snapshot budget")
	}
	return snapshot, nil
}
