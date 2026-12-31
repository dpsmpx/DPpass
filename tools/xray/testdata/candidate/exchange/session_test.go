//go:build linux

package bridge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/xtls/xray-core/app/dispatcher"
	xdns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
)

func serviceTestPipe(limit int32) (*pipe.Reader, *pipe.Writer) {
	return pipe.New(pipe.WithSizeLimit(limit))
}

func testCandidateMixedDNS(t *testing.T, guard *socketGuard) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	var suffix atomic.Uint32
	requests := make(chan string, 16)
	handle := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if len(q.Question) != 1 || q.Question[0].Qtype != dns.TypeA {
			return
		}
		name := q.Question[0].Name
		select {
		case requests <- name:
		default:
			return
		}
		answer := new(dns.Msg).SetReply(q)
		if name == "localhost." {
			answer.Rcode = dns.RcodeNameError
		} else {
			answer.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, byte(suffix.Load()))}}
		}
		_ = w.WriteMsg(answer)
	})
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveProxyDNS(t, tcp, socket, handle)
	start := func(systemDefault bool) (*core.Instance, func()) {
		config := loadMixedDNSConfig(t, "mixed-dns.json", socket.LocalAddr().(*net.UDPAddr).Port, systemDefault)
		inst, stop := guard.start(t, string(config), socketPolicy{"udp", socket.LocalAddr().String(), false})
		d := inst.Dispatcher.(*trackingDispatcher)
		if d.resolver != inst.DNS || !d.resolver.MayUseSystemResolver() {
			t.Fatal("экземпляр и диспетчер не разделяют смешанный резолвер")
		}
		return inst, stop
	}
	expect := func(want string) {
		t.Helper()
		select {
		case name := <-requests:
			if name != want {
				t.Fatalf("получен UDP-запрос %s вместо %s", name, want)
			}
		case <-time.After(time.Second):
			t.Fatal("не получен запрос через UDP")
		}
	}
	const explicit = "explicit.via.example.org."
	const fallback = "default.example.org."
	suffix.Store(7)
	first, stop := start(false)
	if ip := mixedDNSPacket(t, first, "localhost.", dns.RcodeSuccess); !ip.IsLoopback() {
		t.Fatal("нет системного ответа для localhost")
	}
	for _, name := range []string{explicit, fallback} {
		if ip := mixedDNSPacket(t, first, name, dns.RcodeSuccess); !ip.Equal(net.IPv4(192, 0, 2, 7)) {
			t.Fatal("неверный ответ удалённого DNS")
		}
		expect(name)
	}
	suffix.Store(8)
	if ip := mixedDNSPacket(t, first, explicit, dns.RcodeSuccess); !ip.Equal(net.IPv4(192, 0, 2, 7)) {
		t.Fatal("не использован кеш резолвера")
	}
	stop()
	next, stop := start(false)
	if ips, _, err := first.DNS.LookupIP(context.Background(), explicit, xdns.IPOption{IPv4Enable: true}); len(ips) != 0 || !errors.Is(err, net.ErrClosed) {
		t.Fatal("старый резолвер доступен после перезапуска")
	}
	if ip := mixedDNSPacket(t, next, explicit, dns.RcodeSuccess); !ip.Equal(net.IPv4(192, 0, 2, 8)) {
		t.Fatal("ответ перешёл из кеша предыдущего сеанса")
	}
	expect(explicit)
	stop()
	last, stop := start(true)
	mixedDNSPacket(t, last, "localhost.", dns.RcodeNameError)
	expect("localhost.")
	stop()
	if len(requests) != 0 {
		t.Fatal("лишние обращения к серверу DNS")
	}
}

// У двух запросов один канал ClassicNameServer. Отмена первого не
// должна закрыть канал, а Stop обязан прервать все оставшиеся запросы.
func testCandidatePendingDNS(t *testing.T, guard *socketGuard) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	config := loadMixedDNSConfig(t, "mixed-dns.json", socket.LocalAddr().(*net.UDPAddr).Port, false)
	inst, stop := guard.start(t, string(config), socketPolicy{"udp", socket.LocalAddr().String(), false})
	type result struct {
		ips []net.IP
		ttl uint32
		err error
	}
	start := func(ctx context.Context, name string) <-chan result {
		t.Helper()
		done := make(chan result, 1)
		go func() {
			ips, ttl, err := inst.DNS.LookupIP(ctx, name, xdns.IPOption{IPv4Enable: true})
			done <- result{ips, ttl, err}
		}()
		if err := socket.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		raw := make([]byte, 2048)
		n, _, err := socket.ReadFromUDP(raw)
		if err != nil {
			t.Fatal(err)
		}
		q := new(dns.Msg)
		if err := q.Unpack(raw[:n]); err != nil {
			t.Fatal(err)
		}
		if q.Response || len(q.Question) != 1 || q.Question[0].Name != name+"." || q.Question[0].Qtype != dns.TypeA {
			t.Fatal("неожиданный DNS-запрос")
		}
		return done
	}
	expect := func(done <-chan result, closed bool) {
		t.Helper()
		select {
		case r := <-done:
			if len(r.ips) != 0 || r.ttl != 0 || r.err == nil || errors.Is(r.err, net.ErrClosed) != closed {
				t.Fatalf("неверный результат отмены DNS: %+v", r)
			}
		case <-time.After(time.Second):
			t.Fatal("запрос DNS пережил отмену")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := start(ctx, "one.via.example.org")
	second := start(context.Background(), "two.via.example.org")
	cancel()
	expect(first, false)
	third := start(context.Background(), "three.via.example.org")
	gate := &inst.Dispatcher.(*trackingDispatcher).resolver.flows
	gate.mu.Lock()
	live := len(gate.live)
	gate.mu.Unlock()
	if live != 1 || len(guard.sockets) != 1 || len(second) != 0 || len(third) != 0 {
		t.Fatalf("не сохранён общий канал DNS, потоков %d, сокетов %d", live, len(guard.sockets))
	}
	stop()
	expect(second, true)
	expect(third, true)
}

// Успешный обмен требует обычного правила Xray. Принудительной метки
// исходящего нет, а маршрут по умолчанию блокирует любой другой вход.
func testCandidateDispatch(t *testing.T, guard *socketGuard, network, address, prefix string) {
	dest, err := xnet.ParseDestination(network + ":" + address)
	if err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf(`{"log":{"loglevel":"none"},"stats":{},
		"policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
		"routing":{"rules":[{"inboundTag":["tun-in"],"network":%q,"port":%d,"outboundTag":"proxy"}]},
		"outbounds":[{"protocol":"blackhole","tag":"block"},{"protocol":"freedom","tag":"proxy"}]}`, network, dest.Port)
	policy := socketPolicy{network, address, false}
	open := func(inst *core.Instance, tag string) net.Conn {
		t.Helper()
		ctx, cancel := context.WithTimeout(serviceContext(tag), 3*time.Second)
		t.Cleanup(cancel)
		conn, err := core.Dial(ctx, inst, dest)
		if err != nil {
			t.Fatal(err)
		}
		unwatch := context.AfterFunc(ctx, func() { _ = conn.Close() })
		t.Cleanup(func() { unwatch(); _ = conn.Close() })
		// Блокирующий выход может закрыть канал ещё до первой записи.
		n, err := conn.Write([]byte("ping"))
		if (err != nil || n != 4) && (tag == "tun-in" || !errors.Is(err, io.ErrClosedPipe)) {
			t.Fatalf("запись %d: %v", n, err)
		}
		var reply [4]byte
		n, err = io.ReadFull(conn, reply[:])
		if ctx.Err() != nil {
			t.Fatal("диспетчер не завершил обмен вовремя")
		}
		if tag == "tun-in" {
			if err != nil || string(reply[:]) != "ping" {
				t.Fatalf("нет ответа: %d, %v", n, err)
			}
		} else if err == nil || n != 0 || len(guard.sockets) != 0 {
			t.Fatal("обход блокировки по умолчанию")
		}
		return conn
	}
	checkRecord := func(open bool) {
		t.Helper()
		lines, enabled, skipped := ConnSnapshot()
		if !enabled || len(lines) != 1 || skipped != 0 {
			t.Fatal("неверное число записей анализатора")
		}
		f := fields(t, lines[0])
		if f[1] != network || f[2] != "tun-in" || f[4] != address || f[7] != "proxy" || (f[8] == connOpen) != open || f[13] != "4" || f[14] != "4" {
			t.Fatalf("неверный маршрут или счётчики: %q", f)
		}
	}
	reject := func(d *trackingDispatcher, ctx context.Context) {
		t.Helper()
		if link, err := d.Dispatch(ctx, dest); link != nil || !errors.Is(err, errServiceAdmission) {
			t.Fatal("принята запрещённая цель")
		}
		if err := d.DispatchLink(ctx, dest, servicePipe()); !errors.Is(err, errServiceAdmission) {
			t.Fatal("принят канал для запрещённой цели")
		}
	}
	assertRevoked := func(conn net.Conn) {
		t.Helper()
		// cnc.Connection.Write возвращает длину буфера даже при
		// отказе Writer. Проверяем причину и отсутствие ответа.
		if _, err := conn.Write([]byte("late")); !errors.Is(err, errServiceAdmission) {
			t.Fatalf("ожидался отказ записи после отзыва, получено %v", err)
		}
		if n, err := conn.Read(make([]byte, 4)); n != 0 || err == nil {
			t.Fatal("канал получил данные после отзыва")
		}
	}
	first, stop := guard.start(t, config, policy)
	_ = open(first, "other").Close()
	SetConnTracking(true)
	t.Cleanup(func() { SetConnTracking(false) })
	conn := open(first, "tun-in")
	checkRecord(true)
	d := first.Dispatcher.(*trackingDispatcher)
	if err := d.admission.replace([]byte(fmt.Sprintf("v1\t0\t1\ttun\n-\t%s\t%s\t%d", prefix, network, dest.Port))); err != nil {
		t.Fatal(err)
	}
	assertRevoked(conn)
	reject(d, serviceContext("tun-in"))
	checkRecord(false)
	if len(guard.sockets) != 1 {
		t.Fatal("открыт лишний сокет")
	}
	stop()
	SetConnTracking(false)
	next, finish := guard.start(t, config, policy)
	reject(d, context.Background())
	reject(d, serviceContext("tun-in"))
	conn = open(next, "tun-in")
	checkLink := openCandidateLink(t, next, dest)
	if lines, enabled, _ := ConnSnapshot(); enabled || len(lines) != 0 {
		t.Fatal("выключенный анализатор сохранил данные")
	}
	if len(guard.sockets) != 2 {
		t.Fatal("неверное число сокетов после смены сеанса")
	}
	finish()
	checkLink()
	assertRevoked(conn)
}

// Проверяем также путь входа, который передаёт диспетчеру свои каналы.
// Оставляем его открытым до отзыва диспетчера.
func openCandidateLink(t *testing.T, inst *core.Instance, dest xnet.Destination) func() {
	t.Helper()
	ctx, cancel := context.WithTimeout(serviceContext("tun-in"), 3*time.Second)
	t.Cleanup(cancel)
	in, send := serviceTestPipe(4096)
	recv, out := serviceTestPipe(4096)
	result := make(chan error, 1)
	go func() { result <- inst.Dispatcher.DispatchLink(ctx, dest, &proxyLink{Reader: in, Writer: out}) }()
	if err := send.WriteMultiBuffer(buf.MergeBytes(nil, []byte("x"))); err != nil {
		t.Fatal(err)
	}
	reply, err := recv.ReadMultiBufferTimeout(time.Second)
	defer buf.ReleaseMulti(reply)
	if err != nil || reply.Len() != 1 || reply[0].Bytes()[0] != 'x' {
		t.Fatalf("нет ответа DispatchLink: %v", err)
	}
	return func() {
		t.Helper()
		select {
		case err := <-result:
			if err != nil || ctx.Err() != nil {
				t.Fatalf("ошибка завершения DispatchLink: %v, %v", err, ctx.Err())
			}
		case <-time.After(time.Second):
			t.Fatal("DispatchLink не завершился при остановке")
		}
		if err := send.WriteMultiBuffer(buf.MergeBytes(nil, []byte("y"))); err == nil {
			t.Fatal("канал входа пережил отзыв диспетчера")
		}
	}
}

func TestCandidateSessionBoundary(t *testing.T) {
	dispatch := serial.ToTypedMessage(&dispatcher.Config{})
	for label, cfg := range map[string]*core.Config{
		"missing":   {},
		"duplicate": {App: []*serial.TypedMessage{dispatch, dispatch}},
		"unknown":   {App: []*serial.TypedMessage{dispatch, serial.ToTypedMessage(&core.Config{})}},
		"inbound":   {App: []*serial.TypedMessage{dispatch}, Inbound: []*core.InboundHandlerConfig{{}}},
	} {
		t.Run(label, func(t *testing.T) {
			if inst, err := newCandidateInstance(cfg); err == nil || inst != nil {
				t.Fatal("принята конфигурация за границами стенда")
			}
		})
	}
	data := string(loadMixedDNSConfig(t, "mixed-dns.json", 5353, true))
	unsafe := strings.Replace(data, `"disableFallbackIfMatch":true`, `"disableFallbackIfMatch":false`, 1)
	if unsafe == data {
		t.Fatal("нет флага запрета запасного DNS")
	}
	cfg, err := candidateConfig(unsafe)
	if err != nil {
		t.Fatal(err)
	}
	if inst, err := newCandidateInstance(cfg); err == nil || inst != nil {
		t.Fatal("разрешён переход на системный DNS при отказе UDP")
	}
}
