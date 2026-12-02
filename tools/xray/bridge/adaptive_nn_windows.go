//go:build windows

package bridge

import "errors"

// Android-only optional model. Desktop keeps deterministic behavior.
// Keep the shared JNI entry points linkable without accepting unsupported
// configuration or reporting a model snapshot that never existed.
func ConfigureZapret2AdaptiveHosts(text string) error {
    if text == "" { return nil }
    return errors.New("Zapret2 adaptive hosts are unavailable on Windows")
}

func ConfigureZapret2NeuralNetwork(kind string) error {
    return errors.New("Zapret2 local neural network is unavailable on Windows")
}

func ExportZapret2NeuralModel() []byte { return nil }

func AcknowledgeZapret2NeuralModel(saved []byte) error {
    return errors.New("Zapret2 local neural model is unavailable on Windows")
}

func DPTSGeneration() int64 { return -1 }

func TrainRootSocketModel(raw []byte, network string, batch []byte) ([]byte, error) {
    return nil, errors.New("ROOT socket learning requires Android/Linux bridge")
}

func RankRootSocketModel(raw []byte) (byte, error) {
    return 0, errors.New("ROOT socket model unavailable on Windows")
}

func TrainZapret2NeuralFromDPTS(network, methods string, generation int64) error {
    return errors.New("DPTS neural training requires Android/Linux protected bridge")
}

func ConfigureZapret2NeuralModel(raw []byte) error {
    if len(raw) == 0 { return nil }
    return errors.New("Zapret2 local neural model is not supported on Windows")
}
