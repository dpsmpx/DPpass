//go:build linux

package bridge

import (
	"os"
	"testing"
)

// По умолчанию обе стороны работают в одном процессе. Внешний
// сервер нужен для проверки совместимости версий и изоляции гонок.
func startPayloadPeer(t *testing.T, config string) {
	t.Helper()
	peer := os.Getenv("DPPASS_TLS_TEST_PEER")
	if peer == "" {
		startTestXray(t, config)
		return
	}

	startIsolatedPayloadPeer(t, peer, config)
}
