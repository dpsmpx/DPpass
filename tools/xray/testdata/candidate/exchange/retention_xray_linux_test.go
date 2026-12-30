//go:build linux && dppass_retention

package bridge

import (
	"context"
	"net"
	"syscall"
	"testing"

	"github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/transport/internet"
)

func retentionOpener(t *testing.T, p *packetUpPeer, mode string) retentionDial {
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
	return func(t *testing.T, ctx context.Context) (*internet.MemoryStreamConfig, net.Conn, func()) {
		t.Helper()
		inst, stop := g.start(t, string(p.config), socketPolicy{network, p.dest.NetAddr(), false})
		h := inst.Outbound.GetHandler("proxy").(*outbound.Handler)
		conn, err := h.Transport.Dial(ctx, p.dest)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return h.StreamSettings, conn, stop
	}
}
