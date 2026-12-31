//go:build linux

package bridge

import (
	"context"
	"errors"

	"github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/app/proxyman/outbound"
	routingsession "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/socks"
	"google.golang.org/protobuf/proto"
)

type localDispatcher = routing.Dispatcher
type bridgeStats = *stats.Instance

func sessionStats(inst *core.Instance) bridgeStats { return inst.Stats }

func sessionDispatcher(inst *core.Instance) (*trackingDispatcher, bool) {
	d, ok := inst.Dispatcher.(*trackingDispatcher)
	return d, ok
}

func localInstance(ctx context.Context) *core.Instance {
	h := inbound.FromContext(ctx)
	if h == nil || h.Tag != localTag {
		return nil
	}
	return runtime.FromContext(ctx)
}

func routingContext(ctx context.Context) routing.Context {
	return routingsession.AsRoutingContext(ctx)
}

// Отзываем все выходы до ожидания первого из них. Внешний Close
// обработчика 26.12.22 уже ждёт завершения, поэтому вызываем внутренний.
func retireProxyFlows(inst *core.Instance) error {
	var pending []pendingProxy
	for _, handler := range inst.Outbound.ListHandlers(context.Background()) {
		h, ok := handler.(*outbound.Handler)
		if !ok {
			continue
		}
		switch c := h.Proxy.(type) {
		case *connectHandler:
			_ = c.httpsConnect.Close()
			pending = append(pending, pendingProxy{"HTTPS CONNECT", c.drained})
		case *socks4Handler:
			_ = c.socks4Outbound.Close()
			pending = append(pending, pendingProxy{"SOCKS4", c.drained})
		}
	}
	return waitPendingProxies(pending)
}

func newValidationCore(cfg *core.Config) (*core.Instance, error) {
	return newBridgeCore(cfg)
}

func newBridgeCore(cfg *core.Config) (*core.Instance, error) {
	local := false
	for _, in := range cfg.Inbound {
		if in.Tag == localTag {
			local = true
		}
	}
	return newCandidateSession(context.Background(), cfg, local)
}

// Вызывается после checkPolicy. Нужен прежний контроль принятых
// TCP и UDP ASSOCIATE, в том числе до первой передачи диспетчеру.
// Фабрика действует только для локального входа текущего экземпляра.
func localInbound(ctx context.Context, msg *serial.TypedMessage) (proxy.Inbound, proto.Message, error) {
	raw, err := msg.GetInstance()
	if err != nil {
		return nil, nil, err
	}
	cfg, ok := raw.(*socks.ServerConfig)
	if !ok {
		return nil, nil, errors.New("неверный тип локального входа")
	}
	p, err := newLocalProxy(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	return p, cfg, nil
}

func newCandidateSession(ctx context.Context, cfg *core.Config, local bool) (*core.Instance, error) {
	if len(cfg.Extension) != 0 {
		return nil, errors.New("расширения ядра запрещены")
	}
	inst, err := assembleSession(ctx, cfg, local, false)
	if err != nil {
		return nil, err
	}
	for _, in := range cfg.Inbound {
		creator := core.NewInboundProxy
		if in.Tag == localTag {
			creator = localInbound
		}
		handler, err := inbound.NewHandler(inst.Ctx, in, inst.Policy, inst.Stats, inst.Dispatcher, creator)
		if err != nil {
			return nil, errors.Join(err, inst.Close())
		}
		if err = inst.Inbound.AddHandler(inst.Ctx, handler); err != nil {
			return nil, errors.Join(err, handler.Close(), inst.Close())
		}
	}
	return inst, nil
}
