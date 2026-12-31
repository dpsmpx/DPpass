//go:build linux || windows

package bridge

import (
	"context"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// Адаптер API Xray 26.11.9. Логика самого клиента общая со стендом D-134 и D-192.
type proxyLink = transport.Link
type proxyPolicy = policy.Manager
type proxyCounter = stats.Counter

func hasOutboundMux(out *conf.OutboundDetourConfig) bool { return out.MuxSettings != nil }

var _ proxy.Outbound = (*upstreamHysteria)(nil)
var _ proxy.Outbound = (*socks4Outbound)(nil)

func init() {
	common.Must(common.RegisterConfig((*wrapperspb.StringValue)(nil), func(ctx context.Context, message interface{}) (interface{}, error) {
		out, err := newSocks4Outbound([]byte(message.(*wrapperspb.StringValue).Value))
		if err != nil {
			return nil, err
		}
		if err := core.RequireFeatures(ctx, func(p policy.Manager) { out.policy = p }); err != nil {
			return nil, err
		}
		return out, nil
	}))

	common.Must(common.RegisterConfig((*wrapperspb.BytesValue)(nil), func(ctx context.Context, message interface{}) (interface{}, error) {
		out, err := newUpstreamHysteria(message.(*wrapperspb.BytesValue).Value)
		if err != nil {
			return nil, err
		}
		if err := core.RequireFeatures(ctx, func(policies policy.Manager, counters stats.Manager) {
			out.policy = policies
			// Прямой вызов системного dialer не проходит счётчики proxyman.
			out.uplink, out.downlink = counters.GetCounter(uplinkCounter), counters.GetCounter(downlinkCounter)
		}); err != nil {
			_ = out.Close()
			return nil, err
		}
		return out, nil
	}))
}

func (h *upstreamHysteria) Process(ctx context.Context, link *transport.Link, _ internet.Dialer) error {
	return h.process(ctx, link)
}

func (s *socks4Outbound) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	return s.process(ctx, link, dialer)
}

var _ proxy.Outbound = (*workerOutbound)(nil)

func (h *workerOutbound) Process(ctx context.Context, link *transport.Link, _ internet.Dialer) error {
	return h.process(ctx, link)
}
