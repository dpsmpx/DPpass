//go:build linux || windows

package bridge

import (
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
)

// API used only by the exact ordinary local session. No arbitrary tags,
// hosts with suffix matching, permanent leases or raw configuration.
func SetServiceRoute(token int64, host string, slot int, ttl time.Duration) error {
	if token <= 0 {
		return errServiceRoute
	}
	mu.Lock()
	defer mu.Unlock()
	inst, ok := serviceProbeCore()
	if !ok || token != serviceProbeGeneration {
		return errServiceRoute
	}
	d, ok := inst.GetFeature(routing.DispatcherType()).(*trackingDispatcher)
	if !ok {
		return errServiceRoute
	}
	return d.setServiceRoute(host, slot, ttl, time.Now())
}

func ClearServiceRoutes(token int64) error {
	mu.Lock()
	defer mu.Unlock()
	inst, ok := serviceProbeCore()
	if !ok || token != serviceProbeGeneration || token <= 0 {
		return errServiceRoute
	}
	d, ok := inst.GetFeature(routing.DispatcherType()).(*trackingDispatcher)
	if !ok {
		return errServiceRoute
	}
	d.serviceRoutes.clear()
	return nil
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
