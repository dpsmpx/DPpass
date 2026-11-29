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
	return binary.BigEndian.AppendUint64([]byte{byte(transport), 1, byte(localdpi.Downstream)}, uint64(downstream))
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
		{root, "OTHER", sample[:10]},
		{root, "OTHER", binary.BigEndian.AppendUint64([]byte{byte(localdpi.HTTP), 1, byte(localdpi.FirstReplyTimeout)}, 1)},
		{root, "OTHER", binary.BigEndian.AppendUint64([]byte{byte(localdpi.HTTP), 1, byte(localdpi.Cancelled)}, 0)},
		{root, "OTHER", make([]byte, 129*11)},
		{root, "OTHER", binary.BigEndian.AppendUint64([]byte{byte(localdpi.HTTP), 3, byte(localdpi.Downstream)}, 20000)},
	} {
		if out, err := TrainRootSocketModel(tc.model, tc.network, tc.batch); err == nil || out != nil {
			t.Fatal("invalid attempt returned a model")
		}
	}
	if out, err := TrainRootSocketModel(root, "MOBILE", rootSocketSample(localdpi.TLS, 1024)); err != nil || out != nil {
		t.Fatalf("small reply should remain neutral: %v", err)
	}
}

func TestRootSocketModelRankingUsesOnlyTrainedTCPHeads(t *testing.T) {
	raw := generatedExecutorTestModel(t, localdpi.RootSocket, 32)
	w, err := parseExecutorAdaptiveNN(raw, localdpi.RootSocket)
	if err != nil {
		t.Fatal(err)
	}
	split := localdpi.NeuralIndex("split", localdpi.TLS)
	// Neutralize the frozen prior so this exercises V5 context admission.
	clear(w.Output[split])
	w.OutputBias[split] = 0
	w.Parameters += 1000
	for _, key := range nnSparseKeys(w, "http:", split, false, 2) {
		w.Sparse[key] = 4
	}
	for context := range w.ContextBias {
		w.ContextBias[context][split*(adaptiveNNInput+1)] = -1
	}
	for _, context := range []int{0, 2, 4, 6, 8} {
		w.ContextObservations[context] = 1
		w.Observations++
	}
	// OTHER HTTP ties the neutral baseline; MOBILE TLS and WIFI HTTP
	// prefer it. OTHER TLS prefers it as well. QUIC and the untrained
	// heads must not produce bits.
	w.ContextBias[7][split*(adaptiveNNInput+1)] = 0
	w.ContextObservations[7] = 1
	w.Observations++
	raw, err = json.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := RankRootSocketModel(raw); err != nil || got != 0b100101 {
		t.Fatalf("preference bits = %06b, %v", got, err)
	}
	for _, invalid := range [][]byte{
		nil, generatedTestModel(t, 32), generatedExecutorTestModel(t, localdpi.RootPacket, 32),
	} {
		if got, err := RankRootSocketModel(invalid); err == nil || got != 0 {
			t.Fatal("non-ROOT Socket input supplied preferences")
		}
	}
}

func TestRootSocketModelRankingChangesAfterLearning(t *testing.T) {
	raw := generatedExecutorTestModel(t, localdpi.RootSocket, 32)
	w, err := parseExecutorAdaptiveNN(raw, localdpi.RootSocket)
	if err != nil {
		t.Fatal(err)
	}
	split := localdpi.NeuralIndex("split", localdpi.HTTP)
	clear(w.Output[split])
	w.OutputBias[split] = -0.02
	w.ContextObservations[4] = 1 // WIFI/HTTP
	w.Observations = 1
	raw, err = json.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := RankRootSocketModel(raw); err != nil || got != 0b100000 {
		t.Fatalf("pre-training preferences = %06b, %v", got, err)
	}
	updated, err := TrainRootSocketModel(raw, "WIFI", rootSocketSample(localdpi.HTTP, adaptivePayloadThreshold))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := RankRootSocketModel(updated); err != nil || got != 0 {
		t.Fatalf("post-training preferences = %06b, %v", got, err)
	}
}

func TestRootSocketTimeoutTrainsOnlyMatchingContext(t *testing.T) {
	raw := generatedExecutorTestModel(t, localdpi.RootSocket, 32)
	w, err := parseExecutorAdaptiveNN(raw, localdpi.RootSocket)
	if err != nil { t.Fatal(err) }
	split := localdpi.NeuralIndex("split", localdpi.HTTP)
	clear(w.Output[split])
	w.OutputBias[split] = 0
	raw, err = json.Marshal(w)
	if err != nil { t.Fatal(err) }
	batch := binary.BigEndian.AppendUint64([]byte{byte(localdpi.HTTP), 1, byte(localdpi.FirstReplyTimeout)}, 0)
	updated, err := TrainRootSocketModel(raw, "WIFI", batch)
	if err != nil { t.Fatal(err) }
	learned, err := parseExecutorAdaptiveNN(updated, localdpi.RootSocket)
	if err != nil { t.Fatal(err) }
	if learned.Observations != 1 || learned.ContextObservations[4] != 1 ||
		learned.ContextBias[4][split*(adaptiveNNInput+1)] >= 0 {
		t.Fatal("timeout did not update the matching head negatively")
	}
	if got, err := RankRootSocketModel(updated); err != nil || got != 0b100000 {
		t.Fatalf("timeout preferences = %06b, %v", got, err)
	}
}

func TestRootSocketPassLearnsIndependentBaseline(t *testing.T) {
	raw := generatedExecutorTestModel(t, localdpi.RootSocket, 32)
	w, err := parseExecutorAdaptiveNN(raw, localdpi.RootSocket)
	if err != nil { t.Fatal(err) }
	split := localdpi.RootSocketNeuralIndex("split", localdpi.HTTP)
	pass := localdpi.RootSocketNeuralIndex("pass", localdpi.HTTP)
	if pass < 0 || split < 0 || pass == split || localdpi.RootSocketNeuralIndex("pass", localdpi.QUIC) != -1 {
		t.Fatal("wrong ROOT-only output admission")
	}
	clear(w.Output[split])
	clear(w.Output[pass])
	w.OutputBias[split], w.OutputBias[pass] = 0, 0
	raw, err = json.Marshal(w)
	if err != nil { t.Fatal(err) }
	success := binary.BigEndian.AppendUint64([]byte{byte(localdpi.HTTP), 2, byte(localdpi.Downstream)}, adaptivePayloadThreshold)
	updated, err := TrainRootSocketModel(raw, "WIFI", success)
	if err != nil { t.Fatal(err) }
	learned, err := parseExecutorAdaptiveNN(updated, localdpi.RootSocket)
	if err != nil { t.Fatal(err) }
	if learned.ContextObservations[4] != 1 || learned.ContextBias[4][pass*(adaptiveNNInput+1)] <= 0 ||
		learned.ContextBias[4][split*(adaptiveNNInput+1)] != 0 {
		t.Fatal("pass trained the wrong output")
	}
	if got, err := RankRootSocketModel(updated); err != nil || got != 0b100000 {
		t.Fatalf("pass should win its own context: %06b, %v", got, err)
	}
	timeout := binary.BigEndian.AppendUint64([]byte{byte(localdpi.HTTP), 2, byte(localdpi.FirstReplyTimeout)}, 0)
	for i := 0; i < 3; i++ {
		updated, err = TrainRootSocketModel(updated, "WIFI", timeout)
		if err != nil { t.Fatal(err) }
	}
	if got, err := RankRootSocketModel(updated); err != nil || got != 0 {
		t.Fatalf("pass timeouts should lower only its own ranking: %06b, %v", got, err)
	}
	if _, err := parseExecutorAdaptiveNN(updated, localdpi.VPNSocket); err == nil {
		t.Fatal("ROOT pass snapshot admitted as VPN")
	}
}
