//go:build linux && dppass_retention

package bridge

import (
	"context"
	"net"
	"testing"

	"github.com/xtls/xray-core/transport/internet"
)

func retentionOpener(t *testing.T, p *packetUpPeer, mode string) (retentionDial, retentionProbe) {
	setup(t)
	if mode == "grpc" {
		waitGRPCListener(t, int(p.dest.Port))
	}
	return func(t *testing.T, ctx context.Context) (*internet.MemoryStreamConfig, net.Conn, func()) {
		t.Helper()
		stream := p.start(t, allowAll{})
		conn := p.dial(t, ctx, stream)
		return stream, conn, func() {
			if err := Stop(); err != nil {
				t.Fatal(err)
			}
		}
	}, nil
}
