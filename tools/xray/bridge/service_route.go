//go:build linux || windows

package bridge

import (
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
)

const maxServiceRouteRules = 32
const maxServiceRouteLease = 5 * time.Minute

var errServiceRoute = fail(KindConfig, "service route: unavailable or invalid lease")

type serviceRouteLease struct {
	slot int
	expires time.Time
}

// Instance-local, in memory only. Native clock expiry remains effective
// if the client stops polling. An expired rule restores the base route
// for NEW flows only; existing streams are not migrated.
type serviceRouteBook struct {
	mu sync.Mutex
	rules map[string]serviceRouteLease
}

func (b *serviceRouteBook) set(host string, slot int, ttl time.Duration, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, v := range b.rules {
		if !now.Before(v.expires) { delete(b.rules, k) }
	}
	if slot < 0 {
		delete(b.rules, host)
		return true
	}
	if _, exists := b.rules[host]; !exists && len(b.rules) >= maxServiceRouteRules { return false }
	if b.rules == nil { b.rules = make(map[string]serviceRouteLease) }
	b.rules[host] = serviceRouteLease{slot, now.Add(ttl)}
	return true
}

func (b *serviceRouteBook) clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rules = nil
}

func (b *serviceRouteBook) get(host string, now time.Time) (int, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, ok := b.rules[host]
	if !ok { return 0, false }
	if !now.Before(v.expires) { delete(b.rules, host); return 0, false }
	return v.slot, true
}

func serviceRouteTag(slot int) string {
	return "dppass:service-probe:"+string(rune('0'+slot))
}

// API used only by the exact ordinary local session. No arbitrary tags,
// hosts with suffix matching, permanent leases or raw configuration.
func SetServiceRoute(token int64, host string, slot int, ttl time.Duration) error {
	if token <= 0 || !validServiceDomain(host) || !strings.Contains(host, ".") ||
		slot < -1 || slot >= 4 || (slot == -1 && ttl != 0) ||
		(slot >= 0 && (ttl <= 0 || ttl > maxServiceRouteLease)) {
		return errServiceRoute
	}
	mu.Lock()
	defer mu.Unlock()
	inst, ok := serviceProbeCore()
	if !ok || token != serviceProbeGeneration { return errServiceRoute }
	d, ok := inst.GetFeature(routing.DispatcherType()).(*trackingDispatcher)
	if !ok { return errServiceRoute }
	if slot >= 0 && d.outbounds.GetHandler(serviceRouteTag(slot)) == nil { return errServiceRoute }
	if !d.serviceRoutes.set(host, slot, ttl, time.Now()) { return errServiceRoute }
	return nil
}

func ClearServiceRoutes(token int64) error {
	mu.Lock()
	defer mu.Unlock()
	inst, ok := serviceProbeCore()
	if !ok || token != serviceProbeGeneration || token <= 0 { return errServiceRoute }
	d, ok := inst.GetFeature(routing.DispatcherType()).(*trackingDispatcher)
	if !ok { return errServiceRoute }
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

func (r serviceRouteDecision) GetOutboundTag() string { return r.tag }
func (r serviceRouteDecision) GetRuleTag() string { return r.rule }
func (r serviceRouteDecision) GetOutboundGroupTags() []string { return nil }

func (r *serviceRouteRouter) PickRoute(ctx routing.Context) (routing.Route, error) {
	base, err := r.Router.PickRoute(ctx)
	d := r.dispatcher
	if d.admission.scope != "local" || ctx.GetInboundTag() != localTag ||
		ctx.GetNetwork() != xnet.Network_TCP || ctx.GetTargetPort() != 443 ||
		ctx.GetProtocol() != "tls" { return base, err }
	// Never infer a domain from an IP or allow disagreement with SNI.
	raw, ok := ctx.(*routingsession.Context)
	if !ok || raw.Inbound == nil || !raw.Inbound.Source.IsValid() || raw.Outbound == nil { return base, err }
	dest := raw.Outbound.OriginalTarget
	if !dest.IsValid() || dest.Network != xnet.Network_TCP || dest.Port != 443 ||
		!dest.Address.Family().IsDomain() || dest.Address.Domain() != ctx.GetTargetDomain() ||
		!raw.Outbound.RouteTarget.IsValid() || !raw.Outbound.RouteTarget.Address.Family().IsDomain() ||
		raw.Outbound.RouteTarget.Address.Domain() != dest.Address.Domain() { return base, err }
	slot, ok := d.serviceRoutes.get(dest.Address.Domain(), time.Now())
	if !ok || d.outbounds.GetHandler(serviceRouteTag(slot)) == nil { return base, err }
	if err == nil {
		if base == nil || base.GetOutboundTag() != proxyTag { return base, err }
	} else {
		if err != common.ErrNoClue { return base, err }
		handler := d.outbounds.GetDefaultHandler()
		if handler == nil || handler.Tag() != proxyTag { return base, err }
	}
	// The admission gate already checked the original destination and
	// retains revocation ownership of the stream. Check the latest policy
	// again before selecting the candidate; a revoked flow is interrupted.
	if d.admission.policy.Load().blocksDestination(d.admission.scope, dest) { return base, err }
	return serviceRouteDecision{Context: ctx, tag: serviceRouteTag(slot), rule: "dppass:service-adaptation"}, nil
}
