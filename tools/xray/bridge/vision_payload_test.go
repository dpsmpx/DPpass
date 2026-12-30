//go:build linux

package bridge

import (
	"fmt"
	"testing"
	"time"
)

func tlsTestSecurity(t *testing.T) vlessTestSecurity {
	t.Helper()
	const name = "vision.example.test"
	cert, key := loopbackTLSCertificate(t, name)
	return vlessTestSecurity{
		server: fmt.Sprintf(`"security":"tls","tlsSettings":{"certificates":[{"certificateFile":%q,"keyFile":%q,"oneTimeLoading":true}]}`, cert, key),
		client: fmt.Sprintf(`"security":"tls","tlsSettings":{"serverName":%q,"certificates":[{"usage":"verify","certificateFile":%q}]}`, name, cert),
	}
}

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
	const id = "00000000-0000-4000-8000-000000000022"
	// При первом обращении REALITY может ждать пять секунд, пока
	// завершится собственная проба локального сервера TLS.
	port, check := startPayloadServerFor(t, fmt.Sprintf(`"protocol":"vless",
		"settings":{"decryption":"none","clients":[{"id":%q,"flow":%q}]},
		"streamSettings":{"network":"raw",%s}`, id, flow, security.server), dualStackTCPUDP, 8*time.Second)
	type testCase struct {
		label, uuid, client string
		protect, ok         bool
	}
	cases := []testCase{
		{"valid", id, security.client, true, true},
		{"protection-refused", id, security.client, false, false},
		{"wrong-uuid", "00000000-0000-4000-8000-000000000033", security.client, true, false},
	}
	if security.wrongKey != "" {
		cases = append(cases,
			testCase{"wrong-short-id", id, security.wrongID, true, false},
			testCase{"wrong-key", id, security.wrongKey, true, false},
		)
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			check(t, []byte(fmt.Sprintf(`{"log":{"loglevel":"none"},"stats":{},
				"policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
				"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"127.0.0.1","port":%d,"id":%q,"encryption":"none","flow":%q},
				"streamSettings":{"network":"raw",%s}}]}`, port, tc.uuid, flow, tc.client)), tc.protect, tc.ok)
			if activeTransport.Load() == nil {
				t.Fatal("VLESS не получил транспорт сеанса")
			}
		})
	}
}
