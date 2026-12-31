//go:build linux

package bridge

import (
	"context"
	"errors"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet/stat"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// Адаптер API Xray 26.12.22. Реестр заполняется до первого core.New.
type proxyLink = buf.Link
type proxyPolicy = *policy.Instance
type proxyCounter = stats.Counter

func hasOutboundMux(out *conf.OutboundDetourConfig) bool { return out.LegacyMux != nil }

func init() {
	registerOutbound(func() proto.Message { return new(wrapperspb.BytesValue) },
		func(parent *outbound.Handler, p proxyPolicy, message proto.Message) (proxy.Outbound, error) {
			out, err := newUpstreamHysteria(message.(*wrapperspb.BytesValue).Value)
			if err != nil {
				return nil, err
			}
			out.policy = p
			out.uplink, out.downlink = parent.UplinkCounter, parent.DownlinkCounter
			return out, nil
		})
	registerOutbound(func() proto.Message { return new(wrapperspb.StringValue) },
		func(parent *outbound.Handler, p proxyPolicy, message proto.Message) (proxy.Outbound, error) {
			out, err := newSocks4Outbound([]byte(message.(*wrapperspb.StringValue).Value))
			if err != nil {
				return nil, err
			}
			out.policy = p
			return &socks4Handler{socks4Outbound: out, parent: parent}, nil
		})
}

func registerOutbound(newConfig func() proto.Message, create func(*outbound.Handler, proxyPolicy, proto.Message) (proxy.Outbound, error)) {
	key := serial.GetMessageType(newConfig())
	if _, exists := core.ProxyOutbounds[key]; exists {
		panic("мост: тип исходящего proxy уже занят")
	}
	core.ProxyOutbounds[key] = core.ProxyOutboundCreator{
		NewConfig: newConfig,
		Build: func(ctx context.Context, message proto.Message) (proxy.Outbound, error) {
			parent := outbound.FromContext(ctx)
			inst := runtime.FromContext(ctx)
			if parent == nil || parent.Tag() != proxyTag || inst == nil || inst.Policy == nil ||
				parent.UplinkCounter == nil || parent.DownlinkCounter == nil {
				return nil, errors.New("мост: нет контекста или счётчиков исходящего proxy")
			}
			return create(parent, inst.Policy, message)
		},
	}
}

func (h *upstreamHysteria) Process(ctx context.Context, link *buf.Link) error {
	return h.process(ctx, link)
}

// В новой версии Dial не включает учёт трафика. Устанавливаем обёртку
// один раз. Для CONNECT клиент по-прежнему берёт исходный сокет.
type socks4Handler struct {
	*socks4Outbound
	parent *outbound.Handler
}

func (s *socks4Handler) Dial(ctx context.Context, dest xnet.Destination) (stat.Connection, error) {
	conn, err := s.parent.Transport.Dial(ctx, dest)
	if err != nil {
		return nil, err
	}
	return s.parent.WrapStatConn(conn), nil
}

func (s *socks4Handler) Process(ctx context.Context, link *buf.Link) error {
	return s.process(ctx, link, s)
}

// На стенде 26.12.22 proxyman возвращает ошибку Close обработчика.
func (s *socks4Handler) Close() error {
	_ = s.socks4Outbound.Close()
	select {
	case <-s.drained:
		return nil
	case <-time.After(2 * time.Second):
		return errors.New("остановка SOCKS4 не подтверждена (D-199)")
	}
}
