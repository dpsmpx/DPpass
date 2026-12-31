//go:build linux || windows

package bridge

import (
	"context"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/features/stats"

	// Регистрируем обработчики встроенного ядра Xray (D-135). Пакет conf
	// загружает конфигурацию, отдельный CLI проверяет эталоны компилятора.
	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/dns"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/policy"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/app/router"
	_ "github.com/xtls/xray-core/app/stats"
	_ "github.com/xtls/xray-core/transport/internet/httpupgrade"
	_ "github.com/xtls/xray-core/transport/internet/reality"
	_ "github.com/xtls/xray-core/transport/internet/splithttp"
	_ "github.com/xtls/xray-core/transport/internet/tagged/taggedimpl"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/udp"
	_ "github.com/xtls/xray-core/transport/internet/websocket"
)

type localDispatcher = routing.Dispatcher
type bridgeStats = stats.Manager

func newValidationCore(cfg *core.Config) (*core.Instance, error) {
	return core.New(cfg)
}

func newBridgeCore(cfg *core.Config) (*core.Instance, error) {
	return core.New(withConnTracking(cfg))
}

func sessionStats(inst *core.Instance) bridgeStats {
	sm, _ := inst.GetFeature(stats.ManagerType()).(stats.Manager)
	return sm
}

func localInstance(ctx context.Context) *core.Instance {
	in := session.InboundFromContext(ctx)
	if in == nil || in.Tag != localTag {
		return nil
	}
	return core.FromContext(ctx)
}

func sessionDispatcher(inst *core.Instance) (*trackingDispatcher, bool) {
	d, ok := inst.GetFeature(routing.DispatcherType()).(*trackingDispatcher)
	return d, ok
}

func routingContext(ctx context.Context) routing.Context {
	return routingsession.AsRoutingContext(ctx)
}

// Wrap only the dispatcher router, not the core routing feature. This
// runs AFTER Xray sniffing, and only refines the actual proxy decision.
// The original destination must itself be an exact domain, agree with
// the sniffed domain and be TLS/TCP/443. No forced tag or synthetic probe
// traverses this path with a real inbound source and TLS sniff result.
type serviceRouteRouter struct {
	routing.Router
	dispatcher *trackingDispatcher
}

type serviceRouteDecision struct {
	routing.Context
	tag, rule string
}

func (r serviceRouteDecision) GetOutboundTag() string         { return r.tag }
func (r serviceRouteDecision) GetRuleTag() string             { return r.rule }
func (r serviceRouteDecision) GetOutboundGroupTags() []string { return nil }

func (r *serviceRouteRouter) PickRoute(ctx routing.Context) (routing.Route, error) {
	base, err := r.Router.PickRoute(ctx)
	d := r.dispatcher
	raw, ok := ctx.(*routingsession.Context)
	if !ok {
		return base, err
	}
	if err == nil {
		if base == nil || base.GetOutboundTag() != proxyTag {
			return base, err
		}
	} else {
		if err != common.ErrNoClue {
			return base, err
		}
		handler := d.outbounds.GetDefaultHandler()
		if handler == nil || handler.Tag() != proxyTag {
			return base, err
		}
	}
	tag := d.serviceCandidate(raw.Inbound, raw.Outbound, ctx.GetProtocol())
	if tag == "" {
		return base, err
	}
	return serviceRouteDecision{Context: ctx, tag: tag, rule: "dppass:service-adaptation"}, nil
}
