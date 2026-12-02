//go:build windows

package bridge

import "testing"

func TestWindowsLocalModelUnavailable(t *testing.T) {
	if ConfigureZapret2AdaptiveHosts("") != nil {
		t.Fatal("clearing unavailable hosts must be harmless")
	}
	if ConfigureZapret2AdaptiveHosts("example.com") == nil ||
		ConfigureZapret2NeuralNetwork("WIFI") == nil ||
		ConfigureZapret2NeuralModel([]byte("{}")) == nil ||
		AcknowledgeZapret2NeuralModel([]byte("{}")) == nil {
		t.Fatal("unsupported configuration accepted")
	}
	if len(ExportZapret2NeuralModel()) != 0 || DPTSGeneration() != -1 {
		t.Fatal("unsupported model returned evidence")
	}
}
