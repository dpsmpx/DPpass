//go:build linux

package bridge

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type packetUpFixture struct {
	Stream  json.RawMessage
	Invalid []json.RawMessage
}

func readPacketUpFixture(t *testing.T) packetUpFixture {
	t.Helper()
	raw := readNetworkFixture(t, "xhttp-packet-up.json")
	var f packetUpFixture
	if err := json.Unmarshal(raw, &f); err != nil || len(f.Stream) < 3 || len(f.Invalid) != 2 {
		t.Fatalf("повреждён пример packet-up: %v", err)
	}
	return f
}

type packetUpPeer struct {
	dest     xnet.Destination
	config   []byte
	received atomic.Int64
}

func newTransportPeer(t *testing.T, fields, alpn string) *packetUpPeer {
	t.Helper()
	cert, key := loopbackTLSCertificate(t, "payload.example.test")
	dest := xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(dualPayloadPort(t)))
	p := newTransportEcho(t, dest, fmt.Sprintf(`{%s,"security":"tls","tlsSettings":{"alpn":[%q],
        "certificates":[{"certificateFile":%q,"keyFile":%q,"oneTimeLoading":true}]}}`, fields, alpn, cert, key))
	p.config = []byte(fmt.Sprintf(`{"log":{"loglevel":"none"},"stats":{},
        "policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
        "outbounds":[{"tag":"proxy","protocol":"trojan","settings":{"address":"127.0.0.1","port":%d,"password":"test"},
        "streamSettings":{%s,"security":"tls","tlsSettings":{"alpn":[%q],"serverName":"payload.example.test",
        "certificates":[{"usage":"verify","certificateFile":%q}]}}}]}`, p.dest.Port, fields, alpn, cert))
	return p
}

func newTransportEcho(t *testing.T, dest xnet.Destination, stream string) *packetUpPeer {
	t.Helper()
	var server conf.StreamConfig
	if err := json.Unmarshal([]byte(stream), &server); err != nil {
		t.Fatal(err)
	}
	cfg, err := server.Build()
	if err != nil {
		t.Fatal(err)
	}
	memory, err := internet.ToMemoryStreamConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := &packetUpPeer{dest: dest}
	listener, err := listenTestTransport(t.Context(), p.dest, memory, func(c stat.Connection) {
		go func() {
			defer c.Close()
			var b [2048]byte
			for {
				n, err := c.Read(b[:])
				if n > 0 {
					p.received.Add(int64(n))
					if _, err := c.Write(b[:n]); err != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return p
}

type packetUpCounter struct {
	calls   atomic.Int32
	refused chan struct{}
}

func (p *packetUpCounter) Protect(int) bool {
	n := p.calls.Add(1)
	if p.refused == nil || n == 1 {
		return true
	}
	if n == 2 {
		close(p.refused)
	}
	return false
}

func (p *packetUpPeer) echo(t *testing.T, c net.Conn, marker byte) {
	t.Helper()
	p.echoWithin(t, c, marker, 4*time.Second)
}

func (p *packetUpPeer) echoWithin(t *testing.T, c net.Conn, marker byte, timeout time.Duration) {
	t.Helper()
	expected := bytes.Repeat([]byte{marker}, 512)
	before := p.received.Load()
	cancel := time.AfterFunc(timeout, func() { _ = c.Close() })
	defer cancel.Stop()
	if n, err := c.Write(expected); n != len(expected) || err != nil {
		t.Fatalf("запись %d: %v", n, err)
	}
	result := make([]byte, len(expected))
	if _, err := io.ReadFull(c, result); err != nil || !bytes.Equal(expected, result) || p.received.Load() != before+int64(len(expected)) {
		t.Fatalf("ошибка доставки для метки %d: %v", marker, err)
	}
}

// Серверу нужен один и тот же порт loopback для обоих транспортов.
func dualPayloadPort(t *testing.T) int {
	t.Helper()
	return payloadPort(t, "127.0.0.1")
}

func payloadPort(t *testing.T, host string) int {
	t.Helper()
	for range 10 {
		l, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		pc, err := net.ListenPacket("udp", l.Addr().String())
		_ = l.Close()
		if err == nil {
			pc.Close()
			return port
		}
	}
	t.Fatal("не найден свободный порт TCP и UDP на loopback")
	return 0
}
