//go:build linux

package bridge

import (
	"context"
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/xtls/xray-core/app/dispatcher"
	appdns "github.com/xtls/xray-core/app/dns"
	xnet "github.com/xtls/xray-core/common/net"
	xdns "github.com/xtls/xray-core/features/dns"
)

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

func TestTunUDPDispatcherClose(t *testing.T) {
	for _, timeout := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			d := &trackingDispatcher{inner: new(dispatcher.DefaultDispatcher)}
			if !d.tunUDP.begin() {
				t.Fatal("первый вызов не принят")
			}
			done := make(chan error, 1)
			start := time.Now()
			go func() { done <- d.Close() }()
			synctest.Wait()
			if !d.admission.closed.Load() || d.tunUDP.begin() {
				t.Fatal("после начала остановки возможен новый вызов")
			}
			select {
			case <-done:
				t.Fatal("остановка завершилась до возврата обработчика")
			default:
			}
			if timeout {
				if err := <-done; err == nil || time.Since(start) != 2*time.Second {
					t.Fatalf("не подтверждён тайм-аут UDP: %v", err)
				}
			}
			if d.tunUDP.end() {
				t.Fatal("сеанс жив после отзыва")
			}
			if !timeout {
				if err := <-done; err != nil || time.Since(start) != 0 {
					t.Fatalf("остановка не подтверждена после возврата: %v", err)
				}
			}
		})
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
