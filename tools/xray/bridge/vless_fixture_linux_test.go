//go:build linux

package bridge

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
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

func runVLESSPayload(t *testing.T, host, flow string, security vlessTestSecurity, start payloadStart) {
	t.Helper()
	const id = "00000000-0000-4000-8000-000000000022"
	// При первом обращении REALITY может ждать пять секунд, пока
	// завершится собственная проба локального сервера TLS.
	port, check := payloadMatrix(t, host, fmt.Sprintf(`"protocol":"vless",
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
			config := fmt.Sprintf(`{"log":{"loglevel":"none"},"stats":{},
				"policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
				"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":%q,"port":%d,"id":%q,"encryption":"none","flow":%q},
				"streamSettings":{"network":"raw",%s}}]}`, host, port, tc.uuid, flow, tc.client)
			check(t, start(t, config, host, port, tc.protect, true), tc.ok)
			if activeTransport.Load() == nil {
				t.Fatal("VLESS не получил транспорт сеанса")
			}
		})
	}
}

func runVisionUDP443(t *testing.T, host string, security vlessTestSecurity, echoTimeout time.Duration, start payloadStart) {
	t.Helper()
	echo, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	var deliveries atomic.Int32
	go func() {
		var buf [1500]byte
		for {
			n, from, err := echo.ReadFrom(buf[:])
			if err != nil {
				return
			}
			deliveries.Add(1)
			_, _ = echo.WriteTo(buf[:n], from)
		}
	}()

	// На логическом UDP/443 проверяем эхо по IPv4 и HTTP/3 по IPv6.
	h3 := newH3PayloadTarget(t, net.IPv6loopback)
	const id = "00000000-0000-4000-8000-000000000011"
	port := payloadPort(t, host)
	startPayloadPeer(t, fmt.Sprintf(`{
		"log":{"loglevel":"none"},
		"inbounds":[{"listen":%q,"port":%d,"protocol":"vless",
			"settings":{"decryption":"none","clients":[{"id":%q,"flow":"xtls-rprx-vision"}]},
			"streamSettings":{"network":"raw",%s}}],
		"routing":{"rules":[{"type":"field","ip":["::1/128"],"port":443,"outboundTag":"h3"}]},
		"outbounds":[
			{"protocol":"freedom","settings":{"redirect":%q,"finalRules":[{"action":"allow","ip":["127.0.0.1/32"]}]}},
			{"tag":"h3","protocol":"freedom","settings":{"redirect":%q,"finalRules":[{"action":"allow","ip":["::1/128"]}]}}]
	}`, host, port, id, security.server, echo.LocalAddr().String(), h3.addr.String()))
	for _, tc := range []struct {
		flow string
		want bool
	}{
		{"xtls-rprx-vision", false},
		{"xtls-rprx-vision-udp443", true},
	} {
		t.Run(tc.flow, func(t *testing.T) {
			config := fmt.Sprintf(`{
				"log":{"loglevel":"none"},"stats":{},
				"policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
				"outbounds":[{"tag":"proxy","protocol":"vless",
					"settings":{"address":%q,"port":%d,"id":%q,"encryption":"none","flow":%q},
					"streamSettings":{"network":"raw",%s}}]
			}`, host, port, id, tc.flow, security.client)
			client := start(t, config, host, port, true, tc.want)
			if activeTransport.Load() == nil {
				t.Fatal("Vision не получил транспорт сеанса")
			}

			payload := bytes.Repeat([]byte{0x42}, 1200)
			dest := xnet.UDPDestination(xnet.LocalHostIP, 443)
			if !tc.want && client.checkDrop != nil {
				client.checkDrop(t, dest, payload)
				if deliveries.Load() != 0 {
					t.Fatal("пакет доставлен вопреки запрету UDP/443")
				}
				return
			}
			started := time.Now()
			ctx, cancel := context.WithTimeout(t.Context(), echoTimeout)
			defer cancel()
			c, err := core.Dial(ctx, client.instance, dest)
			if err != nil {
				t.Fatal(err)
			}
			closeConn := sync.OnceFunc(func() { _ = c.Close() })
			defer closeConn()
			stop := context.AfterFunc(ctx, closeConn)
			defer stop()
			_, err = c.Write(payload)
			got := make([]byte, len(payload)+1)
			var n int
			if err == nil {
				n, err = c.Read(got)
			}
			if ctx.Err() != nil {
				t.Fatalf("нет результата UDP/443 до истечения срока: %v", ctx.Err())
			}
			closeConn()
			if !tc.want {
				if err == nil || n != 0 || deliveries.Load() != 0 {
					t.Fatalf("обычный Vision пропустил UDP/443, получено %d байт: %v", n, err)
				}
				return
			}
			if err != nil || !bytes.Equal(payload, got[:n]) || deliveries.Load() != 1 {
				t.Fatalf("ожидалось одно эхо UDP/443, получено %d байт, доставок %d: %v", n, deliveries.Load(), err)
			}
			t.Logf("эхо UDP/443 за %v", time.Since(started))
			client.checkHTTP3(t, h3, xnet.UDPDestination(xnet.ParseAddress("::1"), 443))
		})
	}
}
