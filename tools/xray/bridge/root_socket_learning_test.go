//go:build linux

package bridge

import (
	"encoding/binary"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/dpsmpx/dppass/tools/xray/localdpi"
)

func rootSocketSample(transport localdpi.Transport, downstream int64) []byte {
	return binary.BigEndian.AppendUint64([]byte{byte(transport)}, uint64(downstream))
}

func TestRootSocketModelLearnsOnlyMatchingContext(t *testing.T) {
	raw := generatedExecutorTestModel(t, localdpi.RootSocket, 32)
	original, err := parseExecutorAdaptiveNN(raw, localdpi.RootSocket)
	if err != nil {
		t.Fatal(err)
	}
	original.Parameters += 9
	original.Sparse["3"] = 0.25
	raw, err = json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	vpn := generatedTestModel(t, 32)
	if err := ConfigureZapret2NeuralModel(vpn); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ConfigureZapret2NeuralModel(nil) }()

	batch := append(rootSocketSample(localdpi.HTTP, adaptivePayloadThreshold), rootSocketSample(localdpi.TLS, adaptiveSmallResponseThreshold)...)
	batch = append(batch, rootSocketSample(localdpi.TLS, adaptiveSmallResponseThreshold-1)...)
	snapshot, err := TrainRootSocketModel(raw, "WIFI", batch)
	if err != nil {
		t.Fatal(err)
	}
	learned, err := parseExecutorAdaptiveNN(snapshot, localdpi.RootSocket)
	if err != nil {
		t.Fatal(err)
	}
	if learned.Observations != 2 || !reflect.DeepEqual(learned.ContextObservations, []int{0, 0, 0, 1, 1, 0, 0, 0, 0}) {
		t.Fatalf("unexpected observations: %v", learned.ContextObservations)
	}
	index := localdpi.NeuralIndex("split", localdpi.TLS) * (adaptiveNNInput + 1)
	for context, row := range learned.ContextBias {
		for column, value := range row {
			wantChange := (context == 3 || context == 4) &&
				(column == index || column == index+8 || column == index+context-2)
			if wantChange && value <= 0 || !wantChange && value != 0 {
				t.Fatalf("unexpected contextual weight: %d/%d = %f", context, column, value)
			}
		}
	}
	if !reflect.DeepEqual(learned.Sparse, original.Sparse) || !reflect.DeepEqual(learned.Hidden, original.Hidden) ||
		!reflect.DeepEqual(learned.Output, original.Output) || zapret2Neural.weights.Observations != 0 ||
		zapret2Neural.weights.Format != localdpi.ModelFormat() {
		t.Fatal("training mutated sparse weights, the shared extractor, or the VPN model")
	}
}

func TestRootSocketModelRejectsWrongExecutorAndInvalidEvidence(t *testing.T) {
	root := generatedExecutorTestModel(t, localdpi.RootSocket, 32)
	sample := rootSocketSample(localdpi.TLS, adaptivePayloadThreshold)
	for _, tc := range []struct {
		model   []byte
		network string
		batch   []byte
	}{
		{generatedTestModel(t, 32), "WIFI", sample},
		{generatedExecutorTestModel(t, localdpi.RootPacket, 32), "WIFI", sample},
		{root, "NONE", sample},
		{root, "OTHER", rootSocketSample(localdpi.QUIC, adaptivePayloadThreshold)},
		{root, "OTHER", rootSocketSample(localdpi.HTTP, 0)},
		{root, "OTHER", sample[:8]},
		{root, "OTHER", make([]byte, 129*9)},
	} {
		if out, err := TrainRootSocketModel(tc.model, tc.network, tc.batch); err == nil || out != nil {
			t.Fatal("invalid attempt returned a model")
		}
	}
	if out, err := TrainRootSocketModel(root, "MOBILE", rootSocketSample(localdpi.TLS, 1024)); err != nil || out != nil {
		t.Fatalf("small reply should remain neutral: %v", err)
	}
}
