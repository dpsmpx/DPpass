//go:build linux || windows

package bridge

import (
	"strings"
	"sync"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

const maxServiceRouteRules = 32
const maxServiceRouteLease = 5 * time.Minute

var errServiceRoute = fail(KindConfig, "service route: unavailable or invalid lease")

type serviceRouteLease struct {
	slot    int
	expires time.Time
}

// Instance-local, in memory only. Native clock expiry remains effective
// if the client stops polling. An expired rule restores the base route
// for NEW flows only; existing streams are not migrated.
type serviceRouteBook struct {
	mu    sync.Mutex
	rules map[string]serviceRouteLease
}

func (b *serviceRouteBook) set(host string, slot int, ttl time.Duration, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, v := range b.rules {
		if !now.Before(v.expires) {
			delete(b.rules, k)
		}
	}
	if slot < 0 {
		delete(b.rules, host)
		return true
	}
	if _, exists := b.rules[host]; !exists && len(b.rules) >= maxServiceRouteRules {
		return false
	}
	if b.rules == nil {
		b.rules = make(map[string]serviceRouteLease)
	}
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
	if !ok {
		return 0, false
	}
	if !now.Before(v.expires) {
		delete(b.rules, host)
		return 0, false
	}
	return v.slot, true
}

func serviceRouteTag(slot int) string {
	return "dppass:service-probe:" + string(rune('0'+slot))
}

func (d *trackingDispatcher) setServiceRoute(host string, slot int, ttl time.Duration, now time.Time) error {
	if d.admission.scope != "local" || d.admission.closed.Load() ||
		!validServiceDomain(host) || !strings.Contains(host, ".") ||
		slot < -1 || slot >= 4 || (slot == -1 && ttl != 0) ||
		(slot >= 0 && (ttl <= 0 || ttl > maxServiceRouteLease || d.outbounds.GetHandler(serviceRouteTag(slot)) == nil)) {
		return errServiceRoute
	}
	if !d.serviceRoutes.set(host, slot, ttl, now) {
		return errServiceRoute
	}
	return nil
}

// Вызывается после распознавания TLS. Подменить допустимо только уже
// выбранный proxy. При несовпадении SNI с исходным доменом сохраняем
// решение маршрутизатора. Поток остаётся под контролем допуска.
func (d *trackingDispatcher) serviceCandidate(in *session.Inbound, out *session.Outbound, protocol string) string {
	if d.admission.scope != "local" || in == nil || in.Tag != localTag || !in.Source.IsValid() || out == nil || protocol != "tls" {
		return ""
	}
	dest := out.OriginalTarget
	if !dest.IsValid() || dest.Network != xnet.Network_TCP || dest.Port != 443 || !dest.Address.Family().IsDomain() {
		return ""
	}
	for _, target := range []xnet.Destination{out.Target, out.RouteTarget} {
		if !target.IsValid() || target.Network != dest.Network || target.Port != dest.Port ||
			!target.Address.Family().IsDomain() || target.Address.Domain() != dest.Address.Domain() {
			return ""
		}
	}
	slot, ok := d.serviceRoutes.get(dest.Address.Domain(), time.Now())
	if !ok || d.outbounds.GetHandler(serviceRouteTag(slot)) == nil || d.admission.closed.Load() || d.admission.policy.Load().blocksDestination(d.admission.scope, dest) {
		return ""
	}
	return serviceRouteTag(slot)
}
