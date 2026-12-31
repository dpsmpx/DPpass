//go:build linux

package bridge

import "testing"

func TestVisionProxyPayload(t *testing.T) {
	t.Run("tls", func(t *testing.T) { testVLESSProxyPayload(t, "xtls-rprx-vision", tlsTestSecurity(t)) })
	t.Run("reality", func(t *testing.T) { testVLESSProxyPayload(t, "xtls-rprx-vision", realityTestSecurity(t)) })
}

func TestVLESSRealityProxyPayload(t *testing.T) {
	testVLESSProxyPayload(t, "", realityTestSecurity(t))
}

func testVLESSProxyPayload(t *testing.T, flow string, security vlessTestSecurity) {
	setup(t)
	armSockets(nil)
	t.Cleanup(disarmSockets)
	runVLESSPayload(t, "127.0.0.1", flow, security, func(t *testing.T, config, _ string, port int, protect, _ bool) payloadClient {
		return startPinnedPayload(t, []byte(config), port, protect, false)
	})
}
