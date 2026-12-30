//go:build linux

package bridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/core"
	"golang.org/x/sys/unix"
)

const workerConfig = `{"log":{"loglevel":"none"},"stats":{},
    "policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
    "routing":{"rules":[{"ip":["192.0.2.0/24"],"outboundTag":"block"}]},
    "outbounds":[{"protocol":"blackhole","tag":"proxy"},{"protocol":"blackhole","tag":"block"}]}`

type workerGuard struct {
	deny  bool
	calls atomic.Int32
}

func (g *workerGuard) Protect(fd int) bool {
	addr, err := unix.Getsockname(fd)
	if err != nil {
		return false
	}
	switch a := addr.(type) {
	case *unix.SockaddrInet4:
		if a.Port != 0 {
			return false
		}
	case *unix.SockaddrInet6:
		if a.Port != 0 {
			return false
		}
	default:
		return false
	}
	g.calls.Add(1)
	return !g.deny
}

func workerOwner(t *testing.T, child *workerproc.ProtectedWorkerSession, payload []byte, g *workerGuard) *workerCoreCompanion {
	t.Helper()
	start, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	return &workerCoreCompanion{worker: child, startup: start, payload: payload, gate: workerProtectionGate{p: g}}
}

func startWorker(t *testing.T, owner *workerCoreCompanion) (*core.Instance, func()) {
	t.Helper()
	cfg, err := candidateSessionConfig(workerConfig, true)
	if err != nil {
		t.Fatal(err)
	}
	inst, err := owner.newCore(cfg)
	stop := sync.OnceFunc(func() {
		owner.retire()
		if inst != nil {
			if err := inst.Close(); err != nil {
				t.Error(err)
			}
		}
		if err := owner.stop(); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(stop)
	if err != nil {
		t.Fatal(err)
	}
	d := inst.Dispatcher.(*trackingDispatcher)
	if err := d.admission.replace([]byte("v1\t0\t1\ttun")); err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil || !owner.running() {
		t.Fatal("запуск процесса не подтверждён", err)
	}
	if up, down := candidateTraffic(t, inst); up != 0 || down != 0 {
		t.Fatal("счётчики перешли между сеансами")
	}
	return inst, stop
}

func openWorkerInput(t *testing.T, d *trackingDispatcher, target xnet.Destination) (*pipe.Writer, *pipe.Reader, <-chan error) {
	t.Helper()
	in, send := serviceTestPipe(64 * 1024)
	recv, out := serviceTestPipe(64 * 1024)
	link := &proxyLink{Reader: in, Writer: out}
	if target.Network == xnet.Network_UDP {
		link.Reader = &buf.TimeoutWrapperReader{Reader: in}
	}
	ctx, cancel := context.WithCancel(serviceContext("tun-in"))
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() { done <- d.DispatchLink(ctx, target, link) }()
	return send, recv, done
}

func workerReply(t *testing.T, r *pipe.Reader, pending map[byte]xnet.Destination) {
	t.Helper()
	for len(pending) > 0 {
		mb, err := r.ReadMultiBufferTimeout(2 * time.Second)
		defer buf.ReleaseMulti(mb)
		if err != nil || len(mb) == 0 {
			t.Fatal("нет ответа процесса", err)
		}
		for _, pkt := range mb {
			if pkt.Len() != 1 || pkt.UDP == nil || *pkt.UDP != pending[pkt.Byte(0)] {
				t.Fatal("ответ не от того адресата UDP")
			}
			delete(pending, pkt.Byte(0))
		}
	}
}

func checkWorkerTraffic(t *testing.T, inst *core.Instance, want int64) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		up, down := candidateTraffic(t, inst)
		if up == want && down == want {
			return
		}
		if up > want || down > want || time.Now().After(deadline) {
			t.Fatalf("учёт процесса: отправлено %d, получено %d, ожидалось %d", up, down, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func testCandidateWorker(t *testing.T) {
	path, err := filepath.Abs("echo-worker")
	if err != nil {
		t.Fatal(err)
	}
	image, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(image)
	child, err := workerproc.NewVerifiedWorkerSession(path, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("test-echo")
	deny := &workerGuard{deny: true}
	refused := workerOwner(t, child, payload, deny)
	cfg, err := candidateSessionConfig(workerConfig, true)
	if err != nil {
		t.Fatal(err)
	}
	if inst, err := refused.newCore(cfg); inst != nil || err == nil || deny.calls.Load() != 1 || child.Running() {
		t.Fatal("отказ защиты не остановил запуск", err)
	}
	refused.retire()
	if err := refused.stop(); err != nil {
		t.Fatal(err)
	}
	tcp := xnet.TCPDestination(xnet.LocalHostIP, 443)
	a := xnet.UDPDestination(xnet.ParseAddress("203.0.113.1"), 53)
	b := xnet.UDPDestination(xnet.ParseAddress("2001:db8::1"), 53)
	block := xnet.UDPDestination(xnet.ParseAddress("192.0.2.1"), 53)
	var old *trackingDispatcher
	for _, crash := range []bool{true, false} {
		guard := new(workerGuard)
		owner := workerOwner(t, child, payload, guard)
		inst, stop := startWorker(t, owner)
		if guard.calls.Load() != 2 {
			t.Fatal("нет защиты обоих сокетов")
		}
		d := inst.Dispatcher.(*trackingDispatcher)
		if old != nil {
			if link, err := old.Dispatch(serviceContext("tun-in"), tcp); link != nil || err == nil {
				t.Fatal("старый процесс получил доступ к новому")
			}
		}
		sendTCP, recvTCP, doneTCP := openWorkerInput(t, d, tcp)
		if err := sendTCP.WriteMultiBuffer(buf.MultiBuffer{servicePacket(nil, 0x33)}); err != nil {
			t.Fatal(err)
		}
		mb, err := recvTCP.ReadMultiBufferTimeout(2 * time.Second)
		defer buf.ReleaseMulti(mb)
		if err != nil || len(mb) != 1 || !bytes.Equal(mb[0].Bytes(), []byte{0x33}) {
			t.Fatal("нет эха TCP", err)
		}
		send, recv, done := openWorkerInput(t, d, a)
		exchange := func(id byte, both bool) {
			t.Helper()
			if err := send.WriteMultiBuffer(buf.MultiBuffer{servicePacket(nil, id), servicePacket(&block, 9), servicePacket(&b, id)}); err != nil {
				t.Fatal(err)
			}
			want := map[byte]xnet.Destination{id ^ 0x80: b}
			if both {
				want[id^0x40] = a
			}
			workerReply(t, recv, want)
		}
		exchange(1, true)
		if err := d.admission.replace([]byte("v1\t1\t2\ttun\n-\t203.0.113.1/32\tudp\t53")); err != nil {
			t.Fatal(err)
		}
		exchange(2, false)
		if err := d.admission.replace([]byte("v1\t2\t3\ttun")); err != nil {
			t.Fatal(err)
		}
		exchange(3, true)
		checkWorkerTraffic(t, inst, 6)
		if crash {
			if err := send.WriteMultiBuffer(buf.MultiBuffer{servicePacket(&b, 0xff)}); err != nil {
				t.Fatal(err)
			}
			select {
			case <-d.workerUDP.ctx.Done():
			case <-time.After(2 * time.Second):
				t.Fatal("отказ процесса не отозвал поколение")
			}
			if owner.running() {
				t.Fatal("процесс после выхода считается активным")
			}
			if link, err := d.Dispatch(serviceContext("tun-in"), tcp); link != nil || !errors.Is(err, errWorkerInstance) {
				t.Fatal("разрешён запрос после отказа")
			}
			if _, err := child.Start(t.Context(), t.Context(), payload, guard.Protect); !errors.Is(err, workerproc.ErrBusy) {
				t.Fatal("запущен преемник до Stop", err)
			}
		} else {
			stop()
		}
		for _, done := range []<-chan error{done, doneTCP} {
			select {
			case err := <-done:
				if err != nil {
					t.Fatal("ошибка закрытия входа", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("завис вход TUN при остановке процесса")
			}
		}
		if len(d.workerUDP.sockets) != 0 || len(d.workerUDP.peers) != 0 {
			t.Fatal("не освобождены слоты UDP")
		}
		if crash {
			stop()
		}
		old = d
	}
}
