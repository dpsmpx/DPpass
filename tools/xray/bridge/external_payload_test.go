//go:build linux

package bridge

import (
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

func TestExternalProxyPayload(t *testing.T) {
	setup(t)
	armSockets(nil)
	t.Cleanup(disarmSockets)
	const name = "connect.example.test"
	cert, key := loopbackTLSCertificate(t, name)
	for _, proxy := range []struct {
		label, protocol string
		mode            payloadMode
		tls, auth       bool
	}{
		{"socks4", "socks", ipv4TCP, false, false},
		{"socks4a", "socks", ipv4TCP, false, false},
		{"socks5", "socks", dualStackTCPUDP, false, true},
		{"http", "http", dualStackTCP, false, true},
		{"https", "http", dualStackTCP, true, true},
	} {
		t.Run(proxy.label, func(t *testing.T) {
			port := dualPayloadPort(t)
			settings := `"auth":"noauth","udp":false`
			const account = `"accounts":[{"user":"test","pass":"test-password"}]`
			if proxy.protocol == "http" {
				settings = account + `,"allowTransparent":false`
			} else if proxy.auth {
				settings = account + `,"auth":"password","udp":true,"ip":"127.0.0.1"`
			}
			stream := ""
			if proxy.tls {
				stream = fmt.Sprintf(`,"streamSettings":{"network":"raw","security":"tls","tlsSettings":{"certificates":[{"certificateFile":%q,"keyFile":%q,"oneTimeLoading":true}]}}`, cert, key)
			}
			check := startPayloadServerFor(t, fmt.Sprintf(`{"listen":"127.0.0.1","port":%d,"protocol":%q,"settings":{%s}%s}`, port, proxy.protocol, settings, stream), proxy.mode, 4*time.Second)
			for _, tc := range []struct {
				label, password, sni string
				protect, ok          bool
			}{
				{"valid", "test-password", name, true, true},
				{"protection-refused", "test-password", name, false, false},
				{"wrong-password", "wrong-password", name, true, false},
				{"wrong-name", "test-password", "wrong.example.test", true, false},
			} {
				if !proxy.auth && tc.label == "wrong-password" || !proxy.tls && tc.label == "wrong-name" {
					continue
				}
				t.Run(tc.label, func(t *testing.T) {
					if !proxy.auth {
						check(t, socks4BridgeConfig(port, proxy.label == "socks4a"), tc.protect, tc.ok)
						return
					}
					clientStream := ""
					if proxy.tls {
						// This CONNECT server speaks HTTP/1.1 even if its TLS layer offers h2.
						clientStream = fmt.Sprintf(`,"streamSettings":{"network":"raw","security":"tls","tlsSettings":{"serverName":%q,"alpn":["http/1.1"],"certificates":[{"usage":"verify","certificateFile":%q}]}}`, tc.sni, cert)
					}
					config := []byte(fmt.Sprintf(`{"log":{"loglevel":"none"},"stats":{},
                "policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
                "outbounds":[{"tag":"proxy","protocol":%q,"settings":{"address":"127.0.0.1","port":%d,"user":"test","pass":%q}%s}]}`, proxy.protocol, port, tc.password, clientStream))
					check(t, config, tc.protect, tc.ok)
				})
			}
		})
	}
}

// A fixed CONNECT endpoint, with no forwarding or public DNS. A direct dial
// cannot return this stream, and an HTTP/1.1 fallback must not pass the test.
func TestHTTPSProxyHTTP2(t *testing.T) {
	setup(t)
	const name = "h2.example.test"
	cert, key := loopbackTLSCertificate(t, name)
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	var connected atomic.Int32
	const authority = "127.0.0.1:10000"
	const mark = byte(71)
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("test:test-password"))
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.Method != http.MethodConnect || r.Host != authority || r.Header.Get("Proxy-Authorization") != auth {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		connected.Add(1)
		w.WriteHeader(http.StatusOK)
		flush := w.(http.Flusher)
		flush.Flush()
		buf := make([]byte, 4096)
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				for j := range buf[:n] {
					buf[j] ^= mark
				}
				if _, writeErr := w.Write(buf[:n]); writeErr != nil {
					return
				}
				flush.Flush()
			}
			if err != nil {
				return
			}
		}
	}))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{"h2"}}
	server.StartTLS()
	t.Cleanup(server.Close)
	cfg := []byte(fmt.Sprintf(`{"log":{"loglevel":"none"},"stats":{},
       "policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
       "outbounds":[{"tag":"proxy","protocol":"http","settings":{"address":"127.0.0.1","port":%d,"user":"test","pass":"test-password"},
       "streamSettings":{"network":"raw","security":"tls","tlsSettings":{"serverName":%q,"alpn":["h2"],"certificates":[{"usage":"verify","certificateFile":%q}]}}}]}`,
		server.Listener.Addr().(*net.TCPAddr).Port, name, cert))
	protector := &recorder{allow: true, fds: make(chan int, 8)}
	if err := Start(cfg, NoTun, protector); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := Stop(); err != nil {
			t.Error(err)
		}
	})
	dest, err := xnet.ParseDestination("tcp:" + authority)
	if err != nil {
		t.Fatal(err)
	}
	if err := markedExchange(current, dest, mark, 4*time.Second); err != nil {
		t.Fatal(err)
	}
	if connected.Load() != 1 || len(protector.fds) == 0 {
		t.Fatal("missing protected HTTP/2 CONNECT")
	}
}
