//go:build linux

package bridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	appdns "github.com/xtls/xray-core/app/dns"
	xnet "github.com/xtls/xray-core/common/net"
	xdns "github.com/xtls/xray-core/features/dns"
)

// Настоящие SOCKS5 и встроенный DNS Xray. Меняем только порты,
// чтобы не занимать фиксированные порты пользователя на хосте.
func udpStopFixture(t *testing.T) ([]byte, int, *net.UDPConn) {
	t.Helper()
	setup(t)
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	data, err := os.ReadFile("../../../tests/data/network/xray-udp-stop.json")
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	port := freeTCPPort(t)
	config["inbounds"].([]any)[0].(map[string]any)["port"] = port
	config["dns"].(map[string]any)["servers"].([]any)[0].(map[string]any)["port"] = peer.LocalAddr().(*net.UDPAddr).Port
	data, err = json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	return data, port, peer
}

func readStopPacket(t *testing.T, c *net.UDPConn) ([]byte, *net.UDPAddr) {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 2048)
	n, addr, err := c.ReadFromUDP(b)
	if err != nil {
		t.Fatal(err)
	}
	return b[:n], addr
}

func associateUDP(t *testing.T, port int) (net.Conn, *net.UDPAddr) {
	t.Helper()
	c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	handshake := func(request, prefix []byte, n int) []byte {
		t.Helper()
		if _, err := c.Write(request); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, n)
		if _, err := io.ReadFull(c, reply); err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(reply, prefix) {
			t.Fatalf("отказ SOCKS5: %x", reply)
		}
		return reply
	}
	handshake([]byte{5, 1, 2}, []byte{5, 2}, 2)
	handshake([]byte("\x01\x04test\x04test"), []byte{1, 0}, 2)
	reply := handshake([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}, []byte{5, 0, 0, 1, 127, 0, 0, 1}, 10)
	return c, &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(binary.BigEndian.Uint16(reply[8:]))}
}

func checkAssociationClosed(t *testing.T, control net.Conn, relay *net.UDPAddr) {
	t.Helper()
	if err := control.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := control.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Errorf("управляющее соединение после Stop: n=%d err=%v", n, err)
	}
	held, err := net.ListenUDP("udp4", relay)
	if err != nil {
		t.Fatal("порт UDP ASSOCIATE после Stop", err)
	}
	held.Close()
}

func TestUDPStopLocalSOCKS(t *testing.T) {
	config, port, peer := udpStopFixture(t)
	target := peer.LocalAddr().(*net.UDPAddr).Port
	header := []byte{0, 0, 0, 1, 127, 0, 0, 1, byte(target >> 8), byte(target)}
	t.Cleanup(func() { SetConnTracking(false) })
	for i := 0; i < 2; i++ {
		SetConnTracking(i == 1)
		if err := Start(config, NoTun, nil); err != nil {
			t.Fatal(err)
		}
		idle, unused := associateUDP(t, port)
		control, relay := associateUDP(t, port)
		client, err := net.DialUDP("udp4", nil, relay)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close() })
		send := func(msg string) *net.UDPAddr {
			t.Helper()
			if _, err := client.Write(append(header, msg...)); err != nil {
				t.Fatal(err)
			}
			got, src := readStopPacket(t, peer)
			if string(got) != msg {
				t.Fatalf("получен чужой пакет %q", got)
			}
			return src
		}
		msg := fmt.Sprintf("echo-%d", i)
		src := send(msg)
		if _, err := peer.WriteToUDP([]byte(msg), src); err != nil {
			t.Fatal(err)
		}
		got, _ := readStopPacket(t, client)
		if !bytes.Equal(got, append(header, msg...)) {
			t.Fatalf("неверный ответ %x", got)
		}
		src = send("pending")
		if err := Stop(); err != nil {
			t.Fatal(err)
		}
		if _, err := peer.WriteToUDP([]byte("late"), src); err != nil {
			t.Fatal(err)
		}
		checkAssociationClosed(t, control, relay)
		checkAssociationClosed(t, idle, unused)
		if err := client.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if n, err := client.Read(make([]byte, 64)); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("ответ клиенту после Stop: n=%d err=%v", n, err)
		}
	}
}

// Закрытие во время серии датаграмм. Барьер — доставка первого
// пакета конечному получателю. После Stop запись в UDP может вернуть
// ошибку или успешно отправить пакет на уже закрытый порт.
func TestUDPStopDuringBurst(t *testing.T) {
	config, port, peer := udpStopFixture(t)
	target := peer.LocalAddr().(*net.UDPAddr).Port
	data := []byte{0, 0, 0, 1, 127, 0, 0, 1, byte(target >> 8), byte(target), 'a'}
	if err := Start(config, NoTun, nil); err != nil {
		t.Fatal(err)
	}
	control, relay := associateUDP(t, port)
	c, err := net.DialUDP("udp4", nil, relay)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		for i := 0; i < 2000; i++ {
			if _, err := c.Write(data); err != nil {
				return
			}
		}
	}()
	readStopPacket(t, peer)
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
	<-exited
	checkAssociationClosed(t, control, relay)
}

func TestUDPStopResolver(t *testing.T) {
	config, _, peer := udpStopFixture(t)
	checkUDPStopResolver(t, config, peer, "stop.test.", "second.test.")
}

func checkUDPStopResolver(t *testing.T, config []byte, peer *net.UDPConn, name, second string) {
	t.Helper()
	start := func() xdns.Client {
		t.Helper()
		if err := Start(config, NoTun, nil); err != nil {
			t.Fatal(err)
		}
		return current.GetFeature(xdns.ClientType()).(xdns.Client)
	}
	type answer struct {
		ips []net.IP
		err error
	}
	opt := xdns.IPOption{IPv4Enable: true}
	lookup := func(resolver xdns.Client, name string) (<-chan answer, *net.UDPAddr, *dns.Msg) {
		t.Helper()
		result := make(chan answer, 1)
		go func() {
			ips, _, err := resolver.LookupIP(name, opt)
			result <- answer{ips, err}
		}()
		raw, src := readStopPacket(t, peer)
		q := new(dns.Msg)
		if err := q.Unpack(raw); err != nil {
			t.Fatal(err)
		}
		if len(q.Question) != 1 || q.Question[0].Name != name || q.Question[0].Qtype != dns.TypeA {
			t.Fatal("неожиданный DNS-запрос", q.Question)
		}
		return result, src, q
	}
	reply := func(src *net.UDPAddr, q *dns.Msg, last byte) {
		t.Helper()
		a := new(dns.Msg).SetReply(q)
		a.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, last)}}
		data, err := a.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := peer.WriteToUDP(data, src); err != nil {
			t.Fatal(err)
		}
	}
	first := start()
	old, src, q := lookup(first, name)
	other, src2, q2 := lookup(first, second)
	if src.String() != src2.String() || q.Id == q2.Id {
		t.Fatal("ожидались два запроса на одном UDP-канале")
	}
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
	reply(src, q, 1)
	reply(src2, q2, 1)
	// Одного отказа LookupIP недостаточно. Должен завершиться и
	// исходящий freedom, который освобождает сокет асинхронно.
	deadline := time.Now().Add(time.Second)
	for {
		held, err := net.ListenUDP("udp4", src)
		if err == nil {
			defer held.Close()
			break
		}
		if !errors.Is(err, syscall.EADDRINUSE) || time.Now().After(deadline) {
			t.Fatal("сокет старого DNS после Stop", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	next, src, q := lookup(start(), name)
	reply(src, q, 2)
	if got := <-next; got.err != nil || len(got.ips) != 1 || !got.ips[0].Equal(net.IPv4(192, 0, 2, 2)) {
		t.Fatalf("ответ нового резолвера: %v %v", got.ips, got.err)
	}
	for _, ch := range []<-chan answer{old, other} {
		select {
		case got := <-ch:
			if len(got.ips) != 0 || !errors.Is(got.err, net.ErrClosed) {
				t.Fatalf("результат старого резолвера: %v %v", got.ips, got.err)
			}
		case <-time.After(time.Second):
			t.Fatal("запрос пережил Stop")
		}
	}
	if ips, _, err := first.LookupIP(name, opt); len(ips) != 0 || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("старый резолвер доступен после перезапуска: %v %v", ips, err)
	}
}

// Не меняем область фоновых запросов и конфигурации со свободным
// перебором UDP и системного DNS, которые компилятор DPpass не создаёт.
func TestUDPStopResolverScope(t *testing.T) {
	setup(t)
	for _, spec := range []string{
		`"servers":["127.0.0.1","localhost"]`,
		`"servers":["localhost"],"enableParallelQuery":true`,
		`"servers":["localhost"],"serveStale":true`,
		`"servers":["localhost","localhost"]`,
		`"servers":["https://dns.example.org/dns-query","localhost"]`,
		`"servers":[{"address":"127.0.0.1","finalQuery":true},{"address":"localhost","finalQuery":true}],"disableFallbackIfMatch":true`,
		`"servers":["tcp://127.0.0.1"]`,
		`"servers":["127.0.0.1"],"enableParallelQuery":true`,
		`"servers":[{"address":"127.0.0.1","serveStale":true}]`,
	} {
		if err := Start(cfg("", `"dns":{`+spec+`}`), NoTun, nil); err != nil {
			t.Fatal(err)
		}
		r, ok := current.GetFeature(xdns.ClientType()).(*appdns.DNS)
		if !ok || (strings.Contains(spec, "localhost") && !r.MayUseSystemResolver()) {
			t.Fatalf("изменён штатный резолвер %s", spec)
		}
		if err := Stop(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestUDPStopResolverCapacity(t *testing.T) {
	// В отличие от необязательного учёта, при переполнении нельзя
	// открывать канал, который не удастся найти при остановке.
	gate := serviceAdmission{live: make(map[*serviceFlow]struct{})}
	for i := 0; i < maxServiceLive; i++ {
		gate.live[&serviceFlow{}] = struct{}{}
	}
	dest := xnet.UDPDestination(xnet.LocalHostIP, 53)
	if _, flow, err := gate.track(context.Background(), dest, true); flow != nil || err == nil {
		t.Fatal("разрешён неучтённый DNS-канал")
	}
}

func TestUDPStopTimeoutStaysUnconfirmed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Имитируем обработчики, которые не завершились по отмене.
		resolver := &sessionDNS{cancel: func() {}}
		if !resolver.lookups.begin() {
			t.Fatal("резолвер не принял первый запрос")
		}
		server, peer := net.Pipe()
		defer peer.Close()
		client := &localClient{conn: server, cancel: func() {}}
		proxy := &localProxy{clients: map[*localClient]struct{}{client: {}}, drained: make(chan struct{})}
		for _, stop := range []func() error{resolver.retire, proxy.Close} {
			start := time.Now()
			first := stop()
			if first == nil || stop() != first || time.Since(start) != 2*time.Second {
				t.Fatal("тайм-аут не зафиксирован при повторной остановке")
			}
		}
	})
}
