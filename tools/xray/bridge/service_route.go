//go:build linux || windows

package bridge

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
)

const maxServiceRouteRules = 32
const maxServiceRouteLease = 5 * time.Minute

var errServiceRoute = errors.New("service route: unavailable or invalid lease")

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

// Exact local destination only; synthetic measurements, forced internal
// connections, UDP, IP-only targets and other inbounds are excluded.
func (d *trackingDispatcher) serviceRouteContext(ctx context.Context, dest xnet.Destination) context.Context {
	if d.admission.scope != "local" || !d.admission.covered(ctx) ||
		ctx.Value(serviceProbeContextKey{}) != nil ||
		session.GetForcedOutboundTagFromContext(ctx) != "" ||
		dest.Network != xnet.Network_TCP || dest.Port != 443 ||
		dest.Address == nil || !dest.Address.Family().IsDomain() {
		return ctx
	}
	host := dest.Address.Domain()
	slot, ok := d.serviceRoutes.get(host, time.Now())
	if !ok || d.outbounds.GetHandler(serviceRouteTag(slot)) == nil { return ctx }
	// Preserve inbound/user/network context, provide the exact destination
	// to the same router before forcing. The ordinary admission gate was
	// applied before entering this method.
	ob := &session.Outbound{Target: dest, OriginalTarget: dest}
	rctx := session.ContextWithOutbounds(ctx, []*session.Outbound{ob})
	if !d.serviceBaseProxy(rctx) || d.admission.blocks(ctx, dest) { return ctx }
	return session.SetForcedOutboundTagToContext(ctx, serviceRouteTag(slot))
}
