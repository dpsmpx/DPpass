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

// Два API Xray используют одну матрицу целей, данных и отказов.
// От версии зависят запуск сеанса, проба DNS и вход в диспетчер.
type payloadClient struct {
	instance   *core.Instance
	probeDNS   func(string, time.Duration) ProbeResult
	checkHTTP3 func(*testing.T, *h3PayloadTarget, xnet.Destination)
	checkDrop  func(*testing.T, xnet.Destination, []byte)
}

type payloadStart func(t *testing.T, config, host string, port int, protect, wantSocket bool) payloadClient

type payloadMode int

const (
	dualStackTCPUDP payloadMode = iota
	dualStackShadowsocks
	dualStackTCP
	ipv4TCP
)

func (m payloadMode) supports(network, host string) bool {
	if network == "udp" {
		return m == dualStackTCPUDP || m == dualStackShadowsocks
	}
	return m != ipv4TCP || host == "127.0.0.1"
}

func payloadMatrix(t *testing.T, host, inbound string, mode payloadMode, timeout time.Duration) (int, func(*testing.T, payloadClient, bool)) {
	t.Helper()
	var rules, outbounds []string
	type flow struct{ network, host string }
	flows := []flow{{"tcp", "127.0.0.1"}, {"udp", "127.0.0.1"}, {"udp", "127.0.0.1"}, {"tcp", "::1"}, {"udp", "::1"}}
	delivered := make([]atomic.Int32, len(flows))
	route := func(i int, redirect string) {
		tag := fmt.Sprintf("target%d", i)
		rules = append(rules, fmt.Sprintf(`{"type":"field","port":%d,"outboundTag":%q}`, 10000+i, tag))
		outbounds = append(outbounds, fmt.Sprintf(`{"tag":%q,"protocol":"freedom","settings":{
                  "finalRules":[{"action":"allow","ip":["127.0.0.1/32","::1/128"]}],"redirect":%q}}`, tag, redirect))
	}
	for i, f := range flows {
		route(i, markedTarget(t, f.network, net.JoinHostPort(f.host, "0"), byte(i+1), &delivered[i]))
	}
	// Реальные порты DNS знает только сервер профиля. TC с целым
	// вопросом подтверждает доставку, с недостающей записью — нет.
	wrongID := func(a []byte) { a[0] ^= 1 }
	dnsCases := []struct {
		network, host string
		change        func([]byte)
		want          ProbeOutcome
	}{
		{"udp", "127.0.0.1", nil, ProbeOK},
		{"tcp", "127.0.0.1", nil, ProbeOK},
		{"udp", "127.0.0.1", wrongID, ProbeBadAnswer},
		{"tcp", "127.0.0.1", wrongID, ProbeBadAnswer},
		{"udp", "::1", func(a []byte) { a[2] |= 2 }, ProbeOK},
		{"tcp", "::1", nil, ProbeOK},
		{"udp", "::1", func(a []byte) { a[2] |= 2; a[7] = 1 }, ProbeBadAnswer},
		{"tcp", "::1", func(a []byte) { a[14] = 1 }, ProbeBadAnswer},
	}
	dnsHits := make([]atomic.Int32, len(dnsCases))
	for i, d := range dnsCases {
		reply := func(q []byte) []byte {
			dnsHits[i].Add(1)
			if len(q) < 17 {
				return nil
			}
			a := answerTo(q)
			if d.change != nil {
				d.change(a)
			}
			return a
		}
		addr := net.JoinHostPort(d.host, "0")
		if d.network == "udp" {
			pc, err := net.ListenPacket(d.network, addr)
			if err != nil {
				t.Fatal(err)
			}
			serveProbeUDP(t, pc, reply)
			route(10+i, pc.LocalAddr().String())
		} else {
			l, err := net.Listen(d.network, addr)
			if err != nil {
				t.Fatal(err)
			}
			serveProbeTCP(t, l, reply)
			route(10+i, l.Addr().String())
		}
	}
	var h3Targets []*h3PayloadTarget
	if mode.supports("udp", "127.0.0.1") {
		for i, ip := range []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback} {
			target := newH3PayloadTarget(t, ip)
			route(20+i, target.addr.String())
			h3Targets = append(h3Targets, target)
		}
	}
	// Порт сервера выбираем после старта всех целей. Иначе сервер
	// DNS или эха может занять тот же порт UDP.
	port := payloadPort(t, host)
	startPayloadPeer(t, fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"listen":%q,"port":%d,%s}],
       "routing":{"rules":[%s]},"outbounds":[%s]}`, host, port, inbound, strings.Join(rules, ","), strings.Join(outbounds, ",")))
	return port, func(t *testing.T, client payloadClient, ok bool) {
		t.Helper()
		expectedHits := make([]int32, len(dnsCases))
		for i, d := range dnsCases {
			expectedHits[i] = dnsHits[i].Load()
			if ok && mode.supports(d.network, d.host) {
				expectedHits[i]++
			}
		}
		var wg sync.WaitGroup
		for i, f := range flows {
			wg.Go(func() {
				before := delivered[i].Load()
				allowed := ok && mode.supports(f.network, f.host)
				dest, err := xnet.ParseDestination(f.network + ":" + net.JoinHostPort(f.host, fmt.Sprint(10000+i)))
				if err != nil {
					t.Error(err)
					return
				}
				if err := markedExchange(client.instance, dest, byte(i+1), timeout); (err == nil) != allowed || (delivered[i].Load() > before) != allowed {
					t.Errorf("%s цель %d: %v, доставок %d, разрешено %t", f.network, i, err, delivered[i].Load()-before, allowed)
				}
			})
		}
		for i, d := range dnsCases {
			target := d.network + "://" + net.JoinHostPort(d.host, fmt.Sprint(10010+i))
			allowed := ok && mode.supports(d.network, d.host)
			want := d.want
			if !allowed {
				want = ProbeUnreachable
			}
			wg.Go(func() {
				result := client.probeDNS(target, timeout)
				if result.Outcome != want || (result.Received > 0) != allowed {
					t.Errorf("DNS %s: ожидался исход %d, получено %v", target, want, result)
				}
			})
		}
		wg.Wait()
		for i, want := range expectedHits {
			if got := dnsHits[i].Load(); got != want {
				t.Errorf("DNS %s %s порт %d: принято %d запросов, ожидалось %d", dnsCases[i].network, dnsCases[i].host, 10010+i, got, want)
			}
		}
		if ok {
			for i, target := range h3Targets {
				client.checkHTTP3(t, target, xnet.UDPDestination(xnet.IPAddress(target.addr.IP), xnet.Port(10020+i)))
			}
		}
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

func markedExchange(client *core.Instance, dest xnet.Destination, mark byte, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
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
			return fmt.Errorf("сообщение %d, записано %d/%d: %v (контекст: %v)", seq, n, size, err, ctx.Err())
		}
		reply := make([]byte, size+1)
		var n int
		if dest.Network == xnet.Network_UDP {
			n, err = c.Read(reply)
		} else {
			n, err = io.ReadFull(c, reply[:size])
		}
		if err != nil {
			return fmt.Errorf("сообщение %d, прочитано %d/%d: %w (контекст: %v)", seq, n, size, err, ctx.Err())
		}
		for j := range msg {
			msg[j] ^= mark
		}
		if !bytes.Equal(msg, reply[:n]) {
			return fmt.Errorf("ответ на сообщение %d не совпал, длина %d", seq, n)
		}
	}
	return nil
}
