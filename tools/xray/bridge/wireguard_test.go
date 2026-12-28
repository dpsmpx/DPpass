//go:build linux

package bridge

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// The echo services exist only inside the server's userspace WireGuard stack.
// A direct socket cannot reach them. The outer WireGuard endpoint is loopback.
func TestWireGuardProxyCarriesTCPAndUDPThroughProtectedSocket(t *testing.T) {
	testWireGuardProxy(t, false)
}

func TestWireGuardProxyWithPresharedKey(t *testing.T) {
	testWireGuardProxy(t, true)
}

func testWireGuardProxy(t *testing.T, withPSK bool) {
	setup(t)
	serverIPs := []netip.Addr{netip.MustParseAddr("10.214.0.1"), netip.MustParseAddr("fd00:214::1")}
	const client4, client6 = "10.214.0.2", "fd00:214::2"
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverTun, serverNet, err := netstack.CreateNetTUN(serverIPs, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	server := device.NewDevice(serverTun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(server.Close)
	serverConfig := fmt.Sprintf("private_key=%x\npublic_key=%x\nallowed_ip=%s/32\nallowed_ip=%s/128\n", serverKey.Bytes(), clientKey.PublicKey().Bytes(), client4, client6)
	var psk, otherPSK [32]byte
	if withPSK {
		rand.Read(psk[:])
		rand.Read(otherPSK[:])
		serverConfig += fmt.Sprintf("preshared_key=%x\n", psk[:])
	}
	if err := server.IpcSet(serverConfig); err != nil {
		t.Fatalf("configure WireGuard peer: %v", err)
	}
	if err := server.Up(); err != nil {
		t.Fatalf("start WireGuard peer: %v", err)
	}
	serverState, err := server.IpcGet()
	if err != nil {
		t.Fatalf("read WireGuard peer state: %v", err)
	}
	var port string
	for line := range strings.SplitSeq(serverState, "\n") {
		if value, ok := strings.CutPrefix(line, "listen_port="); ok {
			port = value
			break
		}
	}
	if port == "" || port == "0" {
		t.Fatal("WireGuard peer has no listen port")
	}
	const testHost = "wireguard.example.test"
	// Считаем запросы внутри туннеля, до отправки ответа клиенту.
	var udpHits, dnsHits atomic.Int64
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		dnsHits.Add(1)
		reply := new(dns.Msg).SetReply(req)
		for _, q := range req.Question {
			if strings.EqualFold(q.Name, testHost+".") && q.Qtype == dns.TypeA {
				reply.Answer = append(reply.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IP(serverIPs[0].AsSlice()),
				})
			}
		}
		_ = w.WriteMsg(reply)
	})
	var dnsTargets []string
	var h3Targets []*h3PayloadTarget
	for _, ip := range serverIPs {
		addr := netip.AddrPortFrom(ip, 53)
		tcp, err := serverNet.ListenTCPAddrPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tcp.Close() })
		udp, err := serverNet.ListenUDPAddrPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = udp.Close() })
		dnsTargets = append(dnsTargets, serveProxyDNS(t, tcp, udp, handler)...)
		// UDP/443 exists only in the authenticated peer's userspace stack.
		h3, err := serverNet.ListenUDPAddrPort(netip.AddrPortFrom(ip, 443))
		if err != nil {
			t.Fatal(err)
		}
		h3Targets = append(h3Targets, serveH3Payload(t, h3))
	}
	clientConfig := func(publicKey, shared []byte) []byte {
		local4, local6, resolver := client4, client6, serverIPs[0]
		options := ""
		if withPSK {
			local4, local6, resolver = client4+"/32", client6+"/128", serverIPs[1]
			options = `"keepAlive":25,`
		}
		if shared != nil {
			options += fmt.Sprintf(`"preSharedKey":%q,`, base64.StdEncoding.EncodeToString(shared))
		}
		return []byte(fmt.Sprintf(`{
		"log":{"loglevel":"none"}, "stats":{},
		"policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
		"outbounds":[{"tag":"proxy","protocol":"wireguard","settings":{
			"secretKey":%q, "address":[%q,%q], "noKernelTun":true, "mtu":1420, "remoteDNS":[%q],
			"peers":[{%s"publicKey":%q,"endpoint":%q,"allowedIPs":["0.0.0.0/0","::/0"]}]
		}}]
	}`, base64.StdEncoding.EncodeToString(clientKey.Bytes()), local4, local6, resolver.String(),
			options, base64.StdEncoding.EncodeToString(publicKey), "127.0.0.1:"+port))
	}

	var targets []xnet.Destination
	for _, ip := range serverIPs {
		tcp, err := serverNet.ListenTCPAddrPort(netip.AddrPortFrom(ip, 0))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tcp.Close() })
		udp, err := serverNet.ListenUDPAddrPort(netip.AddrPortFrom(ip, 0))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = udp.Close() })
		for _, endpoint := range []struct{ network, address string }{{"tcp", tcp.Addr().String()}, {"udp", udp.LocalAddr().String()}} {
			dest, err := xnet.ParseDestination(endpoint.network + ":" + endpoint.address)
			if err != nil {
				t.Fatal(err)
			}
			targets = append(targets, dest)
		}
		go func() {
			for {
				c, err := tcp.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(10 * time.Second))
					_, _ = io.Copy(c, c)
				}()
			}
		}()
		go func() {
			var buf [1500]byte
			for {
				n, from, err := udp.ReadFrom(buf[:])
				if err != nil {
					return
				}
				udpHits.Add(1)
				_, _ = udp.WriteTo(buf[:n], from)
			}
		}()
	}

	// This reserved name exists only on the DNS server inside the WireGuard peer.
	targets = append(targets, xnet.TCPDestination(xnet.DomainAddress(testHost), targets[0].Port))
	exchange := func(target xnet.Destination, timeout time.Duration) error {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		c, err := core.Dial(ctx, current, target)
		if err != nil {
			return err
		}
		// The in-process Xray client does not implement SetDeadline.
		closeConn := sync.OnceFunc(func() { _ = c.Close() })
		defer closeConn()
		stop := context.AfterFunc(ctx, closeConn)
		defer stop()
		for _, size := range []int{32, 512, 1200} {
			msg := bytes.Repeat([]byte{byte(size)}, size)
			if _, err := c.Write(msg); err != nil {
				return err
			}
			got := make([]byte, size+1)
			var n int
			if target.Network == xnet.Network_UDP {
				n, err = c.Read(got)
			} else {
				n, err = io.ReadFull(c, got[:size])
			}
			if err != nil {
				return err
			}
			if !bytes.Equal(got[:n], msg) {
				return fmt.Errorf("reply differs: sent %d bytes, received %d", len(msg), n)
			}
		}
		return nil
	}
	wrongKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := serverKey.PublicKey().Bytes()
	config := clientConfig(publicKey, nil)
	peerKey := fmt.Sprintf("%x", clientKey.PublicKey().Bytes())
	lastHandshake := wireGuardFixtureHandshake(t, server, peerKey)
	if !lastHandshake.IsZero() {
		t.Fatal("unexpected initial peer handshake")
	}
	type scenario struct {
		name                      string
		payload                   []byte
		allow, keyOK, fixedSource bool
	}
	cases := []scenario{
		{"wrong-peer", clientConfig(wrongKey.PublicKey().Bytes(), nil), true, false, false},
		{"protected", config, true, true, false},
		{"refused", config, false, true, false},
		{"restart", config, true, true, false},
		{"fixed-source", config, true, true, true},
	}
	if withPSK {
		// Единственное отличие между двумя попытками с PSK — сам ключ.
		valid := clientConfig(publicKey, psk[:])
		cases = []scenario{
			{"protected", valid, true, true, false},
			{"wrong-psk", clientConfig(publicKey, otherPSK[:]), true, false, false},
			{"missing-psk", config, true, false, false},
			{"refused", valid, false, true, false},
			{"restart", valid, true, true, false},
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !lastHandshake.IsZero() {
				// The same peer rate-limits new handshakes and quantizes their timestamps.
				time.Sleep(2 * device.HandshakeInitationRate)
			}
			p := &recorder{allow: tc.allow, fds: make(chan int, 16)}
			var protector Protector = p
			var fixed *relayFixtureProtector
			if tc.fixedSource {
				number, err := strconv.Atoi(port)
				if err != nil {
					t.Fatal("fixture port")
				}
				fixed = &relayFixtureProtector{port: uint16(number), allow: true}
				protector = fixed
			}
			beforeUDP, beforeDNS := udpHits.Load(), dnsHits.Load()
			if err := Start(tc.payload, NoTun, protector); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := Stop(); err != nil {
					t.Error(err)
				}
			})
			if tc.allow && tc.keyOK {
				for _, target := range targets {
					if err := exchange(target, 5*time.Second); err != nil {
						t.Errorf("WireGuard %s: %v", target, err)
					}
				}
				d := current.GetFeature(routing.DispatcherType()).(routing.Dispatcher)
				for _, h3 := range h3Targets {
					h3.check(t, d, h3.destination())
				}
			} else if err := exchange(targets[1], time.Second); err == nil {
				t.Fatal("WireGuard returned a UDP response with invalid credentials or refused protection")
			}
			checkProxyDNS(t, dnsTargets, tc.allow && tc.keyOK)
			udp, queries := udpHits.Load()-beforeUDP, dnsHits.Load()-beforeDNS
			handshake := wireGuardFixtureHandshake(t, server, peerKey)
			if tc.allow && tc.keyOK {
				if udp == 0 || queries < int64(len(dnsTargets)) {
					t.Errorf("сервер WireGuard получил недостаточно запросов: UDP %d, DNS %d", udp, queries)
				}
				if handshake.IsZero() || !handshake.After(lastHandshake) {
					t.Fatal("server did not record a new authenticated peer handshake")
				}
			} else if udp != 0 || queries != 0 || !handshake.Equal(lastHandshake) {
				t.Fatal("при отказе на сервере WireGuard появились запросы или новое подтверждённое соединение")
			}
			lastHandshake = handshake
			if fixed != nil {
				if fixed.source.Load() == 0 {
					t.Fatal("WireGuard source port was not published")
				}
				state, err := server.IpcGet()
				if err != nil || !strings.Contains(state, fmt.Sprintf("endpoint=127.0.0.1:%d\n", fixed.source.Load())) {
					t.Fatal("authenticated peer did not observe the published source port")
				}
			} else {
				select {
				case <-p.fds:
				default:
					t.Fatal("WireGuard never asked to protect the outer socket")
				}
			}
		})
	}
}

// Read only the expected peer's handshake timestamp. Never print IPC output:
// it contains the generated private key, even though this is a fixture.
func wireGuardFixtureHandshake(t *testing.T, server *device.Device, expected string) time.Time {
	t.Helper()
	state, err := server.IpcGet()
	if err != nil {
		t.Fatal("cannot read WireGuard fixture state")
	}
	var peer string
	var sec, nsec int64
	var haveSec, haveNsec bool
	for line := range strings.SplitSeq(state, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "public_key":
			if peer != "" || value != expected {
				t.Fatal("unexpected fixture peer")
			}
			peer = value
		case "last_handshake_time_sec", "last_handshake_time_nsec":
			if peer != expected {
				t.Fatal("handshake has no expected peer")
			}
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil || n < 0 {
				t.Fatal("invalid fixture handshake timestamp")
			}
			if key == "last_handshake_time_sec" {
				sec, haveSec = n, true
			} else {
				nsec, haveNsec = n, true
			}
		}
	}
	if peer != expected || !haveSec || !haveNsec || nsec >= 1_000_000_000 {
		t.Fatal("missing or invalid peer handshake evidence")
	}
	if sec == 0 && nsec == 0 {
		return time.Time{}
	}
	return time.Unix(sec, nsec)
}
