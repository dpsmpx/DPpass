//go:build linux

package bridge

import (
	"context"
	"net"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
)

func (target *h3PayloadTarget) check(t *testing.T, d routing.Dispatcher, dest xnet.Destination) {
	t.Helper()
	target.checkVia(t, serviceContext("tun-in"), dest, func(ctx context.Context, adapter *net.UDPConn) error {
		link := &transport.Link{Reader: buf.NewPacketReader(adapter), Writer: buf.NewWriter(adapter)}
		return d.DispatchLink(ctx, dest, link)
	})
}
