//go:build linux

package bridge

import (
	"encoding/binary"
	"errors"

	"github.com/dpsmpx/dppass/tools/xray/localdpi"
)

// TrainRootSocketModel applies a bounded, non-persistent batch to the exact
// ROOT model passed by the app. The caller owns the epoch and disk commit.
// Each record is protocol (one byte) and delivered size (eight bytes, BE).
// No destination features are present, so this updates contextual heads only.
func TrainRootSocketModel(raw []byte, network string, batch []byte) ([]byte, error) {
	const entrySize = 9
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
		received := int64(binary.BigEndian.Uint64(batch[1:entrySize]))
		if received <= 0 {
			return nil, errors.New("invalid ROOT socket downstream count")
		}
		// split is currently the only trainable action admitted by the
		// ROOT TCP helper. pass remains a neutral baseline.
		n.learnObservation(host, "split", received, false)
		batch = batch[entrySize:]
	}
	snapshot := n.export()
	if n.dirty && snapshot == nil {
		return nil, errors.New("ROOT socket model exceeds snapshot budget")
	}
	return snapshot, nil
}
