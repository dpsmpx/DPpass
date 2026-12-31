//go:build linux && !android && dppass_v2fly_fixture

package bridge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/transport/internet"
)

// Запускается только из TestXrayToRealV2Fly. Сервер VMess/TLS, центр
// сертификации и счётчики доставки принадлежат отдельной программе.
func TestWorkerOutboundRealV2Fly(t *testing.T) {
	host := os.Getenv("DPPASS_FIXTURE_SERVER_IP")
	mode := os.Getenv("DPPASS_FIXTURE_MODE")
	onlyXray := mode == "xray-denied" || mode == "xray-untrusted"
	if (host != "127.0.0.1" && host != "::1") || (!onlyXray && mode != "trusted" && mode != "denied" && mode != "untrusted") {
		t.Fatal("неверные параметры локального стенда")
	}
	child, err := workerproc.NewProtectedWorkerSession(os.Getenv("DPPASS_FIXTURE_WORKER"))
	if err != nil {
		t.Fatal(err)
	}
	addr := xnet.ParseAddress(host)
	server := xnet.TCPDestination(addr, fixturePort(t, "DPPASS_FIXTURE_VM_PORT"))
	tcp := xnet.TCPDestination(addr, fixturePort(t, "DPPASS_FIXTURE_TCP_PORT"))
	udp := xnet.UDPDestination(addr, fixturePort(t, "DPPASS_FIXTURE_UDP_PORT"))
	guard := &socketGuard{sockets: make(chan syscall.RawConn, 32)}
	if err := internet.RegisterDialerController(guard.control); err != nil {
		t.Fatal(err)
	}
	installCandidateGuard(t, guard)
	const id = "00000000-0000-4000-8000-000000000001"
	payload := []byte(fmt.Sprintf(`{"address":%q,"port":%d,"id":%q,"server_name":"example.test","cipher":"aes-128-gcm"}`, host, server.Port, id))
	directCore := fmt.Sprintf(`"protocol":"vmess","settings":{"address":%q,"port":%d,"id":%q,"security":"aes-128-gcm"},
        "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"example.test","useSystemCA":true}}`, host, server.Port, id)
	cfg := strings.Replace(workerConfig, `"protocol":"blackhole","tag":"proxy"`, directCore+`,"tag":"proxy"`, 1)
	start := func(native bool) (*core.Instance, func(), func() bool) {
		t.Helper()
		if native {
			inst, stop := guard.start(t, cfg, socketPolicy{"tcp", server.NetAddr(), mode == "xray-denied"})
			return inst, stop, func() bool { return len(guard.sockets) > 0 }
		}
		p := &workerGuard{deny: mode == "denied"}
		inst, stop := startWorker(t, workerOwner(t, child, payload, p))
		return inst, stop, func() bool { return p.calls.Load() > 0 }
	}
	// Последовательность поколений и число пакетов заданы внешним
	// стендом. До Stop предыдущего поколения следующий запуск запрещён.
	order := []bool{onlyXray}
	if mode == "trusted" {
		order = []bool{false, true, false}
	}
	for _, native := range order {
		inst, stop, observed := start(native)
		var want int64
		exchange := func(target xnet.Destination, n int) {
			t.Helper()
			data := bytes.Repeat([]byte{0x19}, n)
			reply, err := exchangeWorkerPayload(t, serviceContext("tun-in"), inst, target, data)
			if mode != "trusted" {
				if err == nil || len(reply) != 0 {
					t.Fatal("ответ после отказа защиты или ошибки доверия TLS")
				}
				return
			}
			if err != nil || !bytes.Equal(reply, bytes.Repeat([]byte{0x19 ^ 0x5a}, n)) {
				t.Fatal("ошибка эха VMess", target.Network, n, err)
			}
			want += int64(n)
		}
		exchange(tcp, 1028)
		if mode == "trusted" {
			for _, n := range []int{1, 1200, workerproc.V2FlyMaxUDPData} {
				exchange(udp, n)
			}
			if !native {
				checkWorkerTraffic(t, inst, want)
			}
		} else {
			exchange(udp, 1)
		}
		// При отказе Protect брокер отзывает канал и завершает процесс.
		if !observed() || child.Running() != (!native && mode != "denied") {
			t.Fatal("неверный владелец внешнего сокета")
		}
		if mode == "xray-untrusted" {
			for range len(guard.sockets) {
				socket := <-guard.sockets
				guard.sockets <- socket
				if socket.Control(func(uintptr) {}) == nil {
					t.Fatal("после ошибки TLS остался открытым сокет VMess до остановки")
				}
			}
		}
		stop()
		if child.Running() {
			t.Fatal("процесс не остановлен")
		}
	}
	if mode == "trusted" {
		for _, native := range []bool{false, true} {
			inst, stop, observed := start(native)
			checkCandidateTun(t, inst, tcp, udp, native)
			if !observed() {
				t.Fatal("не защищён сокет VMess")
			}
			stop()
		}
	}
	if guard.unexpected.Load() {
		t.Fatal("лишний внешний сокет Xray")
	}
}

func checkCandidateTun(t *testing.T, inst *core.Instance, tcp, udp xnet.Destination, native bool) {
	t.Helper()
	d := inst.Dispatcher.(*trackingDispatcher)
	update := func(raw string) error { return d.admission.replace([]byte(raw)) }
	if native {
		if err := update("v1\t0\t1\ttun"); err != nil {
			t.Fatal(err)
		}
	}
	h3 := newH3PayloadTarget(t, udp.Address.IP())
	const block = "\n-\t127.0.0.1/32,::1/128\ttcp,udp\t-"
	deny := func(revision int) {
		t.Helper()
		if err := update(fmt.Sprintf("v1\t%d\t%d\ttun%s", revision, revision+1, block)); err != nil {
			t.Fatal(err)
		}
		for _, dest := range []xnet.Destination{tcp, udp, h3.destination()} {
			if err := d.DispatchLink(serviceContext("tun-in"), dest, servicePipe()); !errors.Is(err, errServiceAdmission) {
				t.Fatal("нет запрета до отправки", err)
			}
		}
	}
	deny(1)
	if err := update("v1\t2\t3\ttun"); err != nil {
		t.Fatal(err)
	}
	inbound := runtime.ContextWithInstance(serviceContext("tun-in"), inst)
	h3.checkVia(t, inbound, h3.destination(), func(ctx context.Context, adapter *net.UDPConn) error {
		link := &buf.Link{Reader: buf.NewPacketReader(adapter), Writer: buf.NewWriter(adapter)}
		return d.DispatchLink(ctx, h3.destination(), link)
	})
	checkTaggedEcho(t, d, tcp)
	checkTaggedEcho(t, d, udp)
	deny(3)
	if !native {
		checkRealWorkerPeers(t, d, udp, 4, update)
	}
}
