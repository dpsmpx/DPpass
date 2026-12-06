//go:build linux

package bridge

import (
	"fmt"
	"net"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
)

func TestExternalProxyTCPAndUDP(t *testing.T) {
	setup(t)
	armSockets(nil)
	t.Cleanup(disarmSockets)
	targets := loopbackEchoTargets(t, "127.0.0.1:0")
	const user = "test-user"
	const password = "test-proxy-password"
	const wrong = "test-rejected-password"
	for _, tc := range []struct {
		name, protocol, clientPassword string
		wantTCP, wantUDP               bool
	}{
		{"SOCKS5 без аутентификации", "socks", "", true, true},
		{"SOCKS5 с паролем", "socks", password, true, true},
		{"SOCKS5 отказ", "socks", wrong, false, false},
		{"HTTP без аутентификации", "http", "", true, false},
		{"HTTP с паролем", "http", password, true, false},
		{"HTTP отказ", "http", wrong, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := listener.Addr().(*net.TCPAddr).Port
			_ = listener.Close()
			serverSettings, account := "", ""
			if tc.clientPassword != "" {
				serverSettings = fmt.Sprintf(`"accounts":[{"user":%q,"pass":%q}],`, user, password)
				account = fmt.Sprintf(`,"user":%q,"pass":%q`, user, tc.clientPassword)
			}
			if tc.protocol == "socks" {
				auth := "noauth"
				if tc.clientPassword != "" {
					auth = "password"
				}
				serverSettings += fmt.Sprintf(`"auth":%q,"udp":true,"ip":"127.0.0.1"`, auth)
			} else {
				serverSettings += `"allowTransparent":false`
			}
			startTestXray(t, fmt.Sprintf(`{
				"log":{"loglevel":"none"},
				"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":%q,"settings":{%s}}],
				"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"]}]}}]
			}`, port, tc.protocol, serverSettings))
			config := []byte(fmt.Sprintf(`{
				"log":{"loglevel":"none"},"stats":{},
				"policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
				"outbounds":[{"tag":"proxy","protocol":%q,"settings":{"address":"127.0.0.1","port":%d%s}}]
			}`, tc.protocol, port, account))
			if err := Start(config, NoTun, nil); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := Stop(); err != nil {
					t.Error(err)
				}
				armSockets(nil)
			})
			for _, flow := range []struct {
				address string
				want    bool
			}{{"tcp:" + targets[0], tc.wantTCP}, {"udp:" + targets[1], tc.wantUDP}} {
				target, err := xnet.ParseDestination(flow.address)
				if err != nil {
					t.Fatal(err)
				}
				if err := exchangeBridgeEcho(target); (err == nil) != flow.want {
					t.Errorf("%s: ожидался полезный ответ %v, ошибка %v", flow.address, flow.want, err)
				}
			}
		})
	}
}
