//go:build linux

package bridge

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

// Only the server knows the actual destinations. A direct dial to the
// requested port cannot produce the expected, destination-specific reply.
func TestTLSProxyPayload(t *testing.T) {
	setup(t)
	armSockets(nil)
	t.Cleanup(disarmSockets)
	const name = "payload.example.test"
	cert, key := loopbackTLSCertificate(t, name)
	for _, proto := range []string{"vmess", "trojan", "vless"} {
		t.Run(proto, func(t *testing.T) {
			var delivered atomic.Int32
			var rules, outbounds []string
			type flow struct{ network, host string }
			flows := []flow{{"tcp", "127.0.0.1"}, {"udp", "127.0.0.1"}, {"udp", "127.0.0.1"}, {"tcp", "::1"}, {"udp", "::1"}}
			route := func(i int, redirect string) {
				tag := fmt.Sprintf("target%d", i)
				rules = append(rules, fmt.Sprintf(`{"type":"field","port":%d,"outboundTag":%q}`, 10000+i, tag))
				outbounds = append(outbounds, fmt.Sprintf(`{"tag":%q,"protocol":"freedom","settings":{
                  "finalRules":[{"action":"allow","ip":["127.0.0.1/32","::1/128"]}],"redirect":%q}}`, tag, redirect))
			}
			for i, f := range flows {
				route(i, markedTarget(t, f.network, net.JoinHostPort(f.host, "0"), byte(i+1), &delivered))
			}
			// Only the TLS server knows the actual DNS listener ports.
			dnsCases := []struct {
				network string
				listen  func(*testing.T, func([]byte) []byte) int
				want    ProbeOutcome
			}{
				{"udp", udpDNS, ProbeOK}, {"tcp", tcpDNSReply, ProbeOK},
				{"udp", udpDNS, ProbeBadAnswer}, {"tcp", tcpDNSReply, ProbeBadAnswer},
			}
			dnsHits := make([]atomic.Int32, len(dnsCases))
			for i, d := range dnsCases {
				port := d.listen(t, func(q []byte) []byte {
					dnsHits[i].Add(1)
					if len(q) < 17 {
						return nil
					}
					a := answerTo(q)
					if d.want == ProbeBadAnswer {
						a[0] ^= 1
					} // response to a different DNS transaction
					return a
				})
				route(10+i, fmt.Sprintf("127.0.0.1:%d", port))
			}
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := listener.Addr().(*net.TCPAddr).Port
			listener.Close()
			field := "id"
			if proto == "trojan" {
				field = "password"
			}
			serverExtra := ""
			if proto == "vless" {
				serverExtra = `,"decryption":"none"`
			}
			const credential = "00000000-0000-4000-8000-000000000022"
			startTestXray(t, fmt.Sprintf(`{
    "log":{"loglevel":"none"},
    "inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":%q,"settings":{"clients":[{%q:%q}]%s},
     "streamSettings":{"network":"raw","security":"tls","tlsSettings":{"certificates":[{"certificateFile":%q,"keyFile":%q,"oneTimeLoading":true}]}}}],
    "routing":{"rules":[%s]},
    "outbounds":[%s]
   }`, port, proto, field, credential, serverExtra, cert, key, strings.Join(rules, ","), strings.Join(outbounds, ",")))
			for _, tc := range []struct {
				label, secret, sni string
				protect, ok        bool
			}{
				{"valid", credential, name, true, true},
				{"protection-refused", credential, name, false, false},
				{"wrong-credential", "00000000-0000-4000-8000-000000000033", name, true, false},
				{"wrong-name", credential, "other.example.test", true, false},
			} {
				t.Run(tc.label, func(t *testing.T) {
					extra := ""
					if proto == "vmess" {
						extra = `,"security":"auto"`
					} else if proto == "vless" {
						extra = `,"encryption":"none"`
					}
					config := []byte(fmt.Sprintf(`{
       "log":{"loglevel":"none"},"stats":{},
       "policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
       "outbounds":[{"tag":"proxy","protocol":%q,"settings":{"address":"127.0.0.1","port":%d,%q:%q%s},
       "streamSettings":{"network":"raw","security":"tls","tlsSettings":{"serverName":%q,"certificates":[{"usage":"verify","certificateFile":%q}]}}}]
     }`, proto, port, field, tc.secret, extra, tc.sni, cert))
					protector := &recorder{allow: tc.protect, fds: make(chan int, 32)}
					if err := Start(config, NoTun, protector); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := Stop(); err != nil {
							t.Error(err)
						}
						armSockets(nil)
					})
					before := delivered.Load()
					var wg sync.WaitGroup
					for i, f := range flows {
						wg.Go(func() {
							dest, err := xnet.ParseDestination(f.network + ":" + net.JoinHostPort(f.host, fmt.Sprint(10000+i)))
							if err != nil {
								t.Error(err)
								return
							}
							if err := markedExchange(current, dest, byte(i+1)); (err == nil) != tc.ok {
								t.Errorf("%s target %d: %v", f.network, i, err)
							}
						})
					}
					generation := DNSProbeGeneration()
					for i, d := range dnsCases {
						target := fmt.Sprintf("%s://127.0.0.1:%d", d.network, 10010+i)
						want := d.want
						if !tc.ok {
							want = ProbeUnreachable
						}
						wg.Go(func() {
							hits := dnsHits[i].Load()
							result := ProbeDNSForGeneration(generation, target, 4*time.Second)
							if result.Outcome != want || (result.Received > 0) != tc.ok ||
								(dnsHits[i].Load() > hits) != tc.ok {
								t.Errorf("DNS %s: %v, deliveries %d", target, result, dnsHits[i].Load()-hits)
							}
						})
					}
					wg.Wait()
					if len(protector.fds) == 0 {
						t.Error("no protection callback")
					}
					if tc.ok && delivered.Load() == before {
						t.Error("missing delivery through proxy")
					}
					if !tc.ok && delivered.Load() != before {
						t.Error("rejected session reached a target")
					}
				})
			}
		})
	}
}

func markedTarget(t *testing.T, network, address string, mark byte, delivered *atomic.Int32) string {
	t.Helper()
	if network == "tcp" {
		l, err := net.Listen("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					c.SetDeadline(time.Now().Add(5 * time.Second))
					b := make([]byte, 4096)
					for {
						n, err := c.Read(b)
						if err != nil {
							return
						}
						delivered.Add(1)
						for j := range b[:n] {
							b[j] ^= mark
						}
						if _, err = c.Write(b[:n]); err != nil {
							return
						}
					}
				}()
			}
		}()
		return l.Addr().String()
	}
	l, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		b := make([]byte, 4096)
		for {
			n, from, err := l.ReadFrom(b)
			if err != nil {
				return
			}
			delivered.Add(1)
			for j := range b[:n] {
				b[j] ^= mark
			}
			if _, err = l.WriteTo(b[:n], from); err != nil {
				return
			}
		}
	}()
	return l.LocalAddr().String()
}

func markedExchange(client *core.Instance, dest xnet.Destination, mark byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	c, err := core.Dial(ctx, client, dest)
	if err != nil {
		return err
	}
	closeConn := sync.OnceFunc(func() { c.Close() })
	defer closeConn()
	stop := context.AfterFunc(ctx, closeConn)
	defer stop()
	for seq, size := range []int{32, 512, 1200, 2048, 32} {
		msg := bytes.Repeat([]byte{byte(seq + 17)}, size)
		if n, err := c.Write(msg); err != nil || n != size {
			return fmt.Errorf("write %d/%d: %v", n, size, err)
		}
		reply := make([]byte, size+1)
		var n int
		if dest.Network == xnet.Network_UDP {
			n, err = c.Read(reply)
		} else {
			n, err = io.ReadFull(c, reply[:size])
		}
		if err != nil {
			return err
		}
		for j := range msg {
			msg[j] ^= mark
		}
		if !bytes.Equal(msg, reply[:n]) {
			return fmt.Errorf("unexpected payload at sequence %d, length %d", seq, n)
		}
	}
	return nil
}
