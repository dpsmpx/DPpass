//go:build linux && dppass_retention

package bridge

import (
	"context"
	"net"
	"syscall"
	"testing"
	"weak"

	"github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
)

func retentionOpener(t *testing.T, p *packetUpPeer, mode string) (retentionDial, retentionProbe) {
	t.Helper()
	g := &socketGuard{sockets: make(chan syscall.RawConn, 32)}
	if err := internet.RegisterDialerController(g.control); err != nil {
		t.Fatal(err)
	}
	installCandidateGuard(t, g)
	t.Cleanup(func() {
		if g.unexpected.Load() {
			t.Fatal("посторонний маршрут при измерении")
		}
	})
	network := "tcp"
	if mode == "xhttp3" {
		network = "udp"
	}
	var last weak.Pointer[core.Instance]
	dial := func(t *testing.T, ctx context.Context) (*internet.MemoryStreamConfig, net.Conn, func()) {
		t.Helper()
		inst, stop := g.start(t, string(p.config), socketPolicy{network, p.dest.NetAddr(), false})
		last = weak.Make(inst)
		h := inst.Outbound.GetHandler("proxy").(*outbound.Handler)
		conn, err := h.Transport.Dial(ctx, p.dest)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return h.StreamSettings, conn, stop
	}
	return dial, func(t *testing.T, sample func(string)) {
		inspectSystemDialer(t, last, sample)
	}
}

// Только в изолированном тестовом процессе после остановки сервера
// и последнего клиента. Ссылки системного набирателя глобальны.
// Менять их одновременно с обращениями к ядру нельзя.
func inspectSystemDialer(t *testing.T, last weak.Pointer[core.Instance], sample func(string)) {
	t.Helper()
	sample("control")
	if inst := last.Value(); inst != nil {
		internet.InitSystemDialer(nil, inst.Outbound)
	} else {
		t.Fatal("нет последнего экземпляра для сравнения ссылок")
	}
	sample("outbound-only")
	if inst := last.Value(); inst != nil {
		internet.InitSystemDialer(inst.DNS, nil)
	} else {
		t.Fatal("нет экземпляра для проверки отдельной ссылки DNS")
	}
	sample("dns-only")
	internet.InitSystemDialer(nil, nil)
	sample("detached")
}
