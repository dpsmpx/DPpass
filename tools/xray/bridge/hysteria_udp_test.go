//go:build linux

package bridge

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// Один вход диспетчера, три разных адресата. Только цель знает свою
// метку. Проверяем источник и данные, порядок прихода несущественен.
func checkHysteriaUDPAssociation(t *testing.T, host string) {
	t.Helper()
	other := "::1"
	if host == other {
		other = "127.0.0.1"
	}
	var hits [3]atomic.Int32
	var peers [3]xnet.Destination
	for i, ip := range []string{host, host, other} {
		addr := markedTarget(t, "udp", net.JoinHostPort(ip, "0"), byte(i+1), &hits[i])
		var err error
		peers[i], err = xnet.ParseDestination("udp:" + addr)
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(serviceContext("tun-in"), 6*time.Second)
	defer cancel()
	in, send := pipe.New(pipe.WithSizeLimit(64 * 1024))
	recv, out := pipe.New(pipe.WithSizeLimit(64 * 1024))
	d := current.GetFeature(routing.DispatcherType()).(routing.Dispatcher)
	done := make(chan error, 1)
	go func() {
		done <- d.DispatchLink(ctx, peers[0], &transport.Link{Reader: &buf.TimeoutWrapperReader{Reader: in}, Writer: out})
	}()
	beforeUp, beforeDown, _ := Traffic()
	var total int64
	packet := func(peer *xnet.Destination, id byte, size int) *buf.Buffer {
		b := buf.FromBytes(bytes.Repeat([]byte{id}, size))
		b.UDP = peer
		return b
	}
	type replies map[xnet.Destination][]byte
	exchange := func(batch buf.MultiBuffer, pending replies) {
		t.Helper()
		if err := send.WriteMultiBuffer(batch); err != nil {
			t.Fatal(err)
		}
		for len(pending) > 0 {
			mb, err := recv.ReadMultiBufferTimeout(2 * time.Second)
			defer buf.ReleaseMulti(mb)
			if err != nil || len(mb) == 0 {
				t.Fatalf("Hysteria 2: не хватает ответов UDP (%d): %v", len(pending), err)
			}
			for _, b := range mb {
				if b.UDP == nil {
					t.Fatal("у ответа UDP нет источника")
				}
				want, ok := pending[*b.UDP]
				if !ok || !bytes.Equal(b.Bytes(), want) {
					t.Fatalf("неожиданный ответ UDP от %v, длина %d", b.UDP, b.Len())
				}
				total += int64(len(want))
				delete(pending, *b.UDP)
			}
		}
	}
	// У числовых адресов стенда длина адреса занимает один байт.
	maxData := 4096 - 9 - len(peers[1].NetAddr())
	exchange(buf.MultiBuffer{
		packet(&peers[0], 11, 1),
		packet(&peers[1], 12, 1200),
		packet(&peers[2], 13, 2048),
	}, replies{
		peers[0]: {11 ^ 1},
		peers[1]: bytes.Repeat([]byte{12 ^ 2}, 1200),
		peers[2]: bytes.Repeat([]byte{13 ^ 3}, 2048),
	})
	exchange(buf.MultiBuffer{packet(&peers[1], 14, maxData)}, replies{
		peers[1]: bytes.Repeat([]byte{14 ^ 2}, maxData),
	})
	// Отказ в середине группы не должен менять адрес следующего пакета.
	exchange(buf.MultiBuffer{
		packet(&peers[2], 15, 17),
		packet(&peers[1], 16, maxData+1),
		packet(nil, 17, 32),
	}, replies{
		peers[2]: bytes.Repeat([]byte{15 ^ 3}, 17),
		peers[0]: bytes.Repeat([]byte{17 ^ 1}, 32),
	})
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("не остановлен общий вход UDP")
	}
	for i := range hits {
		if n := hits[i].Load(); n != 2 {
			t.Errorf("цель %d получила %d датаграмм вместо двух", i, n)
		}
	}
	up, down, ok := Traffic()
	if !ok || up-beforeUp != total || down-beforeDown != total {
		t.Errorf("учёт UDP: передано %d, принято %d, ожидалось по %d", up-beforeUp, down-beforeDown, total)
	}
}

type hysteriaUDPStub struct {
	source          string
	sent            []string
	failAt, updates int
}

func (s *hysteriaUDPStub) Update()                          { s.updates++ }
func (s *hysteriaUDPStub) Close() error                     { return nil }
func (s *hysteriaUDPStub) Receive() ([]byte, string, error) { return []byte{1}, s.source, nil }
func (s *hysteriaUDPStub) Send(_ []byte, addr string) error {
	s.sent = append(s.sent, addr)
	if len(s.sent) == s.failAt {
		return errors.New("private " + addr)
	}
	return nil
}

func TestHysteriaUDPHeaderAndPeer(t *testing.T) {
	target := xnet.UDPDestination(xnet.LocalHostIP, 53)
	for _, tc := range []struct{ label, limit int }{{59, 4024}, {60, 4022}} {
		// Адрес с портом занимает 63 или 64 байта. Поле длины
		// при переходе границы требует ещё одного байта.
		peer := xnet.UDPDestination(xnet.DomainAddress(strings.Repeat("a", tc.label)), 443)
		exact := buf.FromBytes(make([]byte, tc.limit))
		large := buf.FromBytes(make([]byte, tc.limit+1))
		exact.UDP, large.UDP = &peer, &peer
		conn := new(hysteriaUDPStub)
		var up stats.Counter
		writer := hysteriaDatagramWriter{conn: conn, target: target, uplink: &up, activity: conn}
		batch := buf.MultiBuffer{exact, large, nil, buf.New()}
		for _, bad := range []xnet.Destination{
			xnet.TCPDestination(target.Address, 53),
			{Network: xnet.Network_UDP, Port: 53},
			xnet.UDPDestination(target.Address, 0),
			xnet.UDPDestination(xnet.AnyIP, 53),
			xnet.UDPDestination(xnet.DomainAddress("bad name"), 53),
		} {
			batch = append(batch, servicePacket(&bad, 2))
		}
		if err := writer.WriteMultiBuffer(append(batch, servicePacket(nil, 3))); err != nil {
			t.Fatal(err)
		}
		if len(conn.sent) != 2 || conn.sent[0] != peer.NetAddr() || conn.sent[1] != target.NetAddr() ||
			up.Value() != int64(tc.limit+1) || conn.updates != 2 {
			t.Fatalf("граница %d: назначения %v, байты %d, активность %d", tc.limit, conn.sent, up.Value(), conn.updates)
		}
	}
}

func TestHysteriaUDPSendError(t *testing.T) {
	conn := &hysteriaUDPStub{failAt: 2}
	var up stats.Counter
	target := xnet.UDPDestination(xnet.LocalHostIP, 53)
	writer := hysteriaDatagramWriter{conn: conn, target: target, uplink: &up, activity: conn}
	batch := buf.MultiBuffer{servicePacket(nil, 1), servicePacket(nil, 2), servicePacket(nil, 3)}
	err := writer.WriteMultiBuffer(batch)
	if err == nil || strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), target.NetAddr()) {
		t.Fatal("нужна ошибка без данных клиента")
	}
	if len(conn.sent) != 2 || up.Value() != 1 || conn.updates != 1 {
		t.Fatalf("попытки %d, байты %d, активность %d", len(conn.sent), up.Value(), conn.updates)
	}
	for _, b := range batch {
		if b != nil {
			t.Fatal("группа не освобождена после ошибки")
		}
	}
}

func TestHysteriaUDPReplySource(t *testing.T) {
	for _, source := range []string{"127.0.0.1:53", "[2001:db8::1]:53", "DNS.example.:65535"} {
		mb, err := (hysteriaDatagramReader{&hysteriaUDPStub{source: source}}).ReadMultiBuffer()
		defer buf.ReleaseMulti(mb)
		if err != nil || len(mb) != 1 || mb[0].UDP == nil || mb[0].UDP.NetAddr() != source {
			t.Errorf("потерян источник %q", source)
		}
	}
	for _, source := range []string{":53", "0.0.0.0:53", "[::]:53", "[fe80::1%wlan0]:53",
		"bad name:53", " dns.example:53", "[dns.example]:53", "dns.example:0", "127.0.0.1:65536"} {
		mb, err := (hysteriaDatagramReader{&hysteriaUDPStub{source: source}}).ReadMultiBuffer()
		defer buf.ReleaseMulti(mb)
		if err == nil || len(mb) != 0 || strings.Contains(err.Error(), source) {
			t.Errorf("неверный источник %q принят либо попал в ошибку", source)
		}
	}
}
