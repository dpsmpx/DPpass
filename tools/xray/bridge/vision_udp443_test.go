//go:build linux

package bridge

import (
	"testing"
	"time"
)

func TestVisionUDP443RequiresExplicitClientFlow(t *testing.T) {
	testVisionUDP443(t, tlsTestSecurity(t), 3*time.Second)
}

func TestVisionRealityUDP443RequiresExplicitClientFlow(t *testing.T) {
	// Сервер REALITY может ждать 5 с, пока завершится первая проба
	// локальной цели. Сначала требуем ответ на одну дейтаграмму,
	// затем начинаем QUIC с его обычным лимитом рукопожатия.
	testVisionUDP443(t, realityTestSecurity(t), 8*time.Second)
}

func testVisionUDP443(t *testing.T, security vlessTestSecurity, echoTimeout time.Duration) {
	setup(t)
	armSockets(nil)
	t.Cleanup(disarmSockets)
	runVisionUDP443(t, "127.0.0.1", security, echoTimeout, func(t *testing.T, config, _ string, _ int, _, _ bool) payloadClient {
		if err := Start([]byte(config), NoTun, nil); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := Stop(); err != nil {
				t.Error(err)
			}
		})
		return pinnedPayloadClient()
	})
}
