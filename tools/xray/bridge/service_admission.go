package bridge

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
)

const maxServiceAdmissionBytes = 2 * 1024 * 1024

var errServiceAdmission = errors.New("service firewall: destination denied")
var errServicePolicy = errors.New("service firewall: invalid or unsupported revision")

type serviceDomain struct {
	name string
	suffix bool
}

type servicePorts struct { first, last uint16 }

type serviceBlock struct {
	domains []serviceDomain
	ips []netip.Prefix
	protocols []string
	ports []servicePorts
}

type serviceAdmissionPolicy struct {
	revision int64
	rules []serviceBlock
}

// One gate per dispatcher instance, never the analyzer's
// bounded tracker. A policy cannot survive Stop into a different owner.
// Scope is initialized before core.Start and never mutated afterwards.
type serviceAdmission struct {
	scope string
	policy atomic.Pointer[serviceAdmissionPolicy]
	mu sync.Mutex
	live map[*serviceFlow]struct{}
	overflow bool
	closed bool
}

func (a *serviceAdmission) replace(raw []byte) error {
	expected, scope, next, err := parseServiceAdmission(raw)
	if err != nil || scope != a.scope || a.scope == "" {
		return errServicePolicy
	}
	a.mu.Lock()
	old := a.policy.Load()
	current := int64(0)
	if old != nil { current = old.revision }
	// An untracked flow admitted before policy activation cannot be
	// proven closed. Keep the old revision; never claim full coverage.
	if a.closed || expected != current || (a.overflow && len(next.rules) > 0) {
		a.mu.Unlock()
		return errServicePolicy
	}
	var revoked []*serviceFlow
	for flow := range a.live {
		if next.blocksDestination(a.scope, flow.dest) {
			flow.revoked.Store(true)
			revoked = append(revoked, flow)
		}
	}
	a.policy.Store(next)
	a.mu.Unlock()
	// Interrupt outside the admission lock: transport callbacks can
	// complete a flow and remove it from the registry.
	for _, flow := range revoked { flow.abort() }
	return nil
}

func (a *serviceAdmission) blocks(ctx context.Context, dest xnet.Destination) bool {
	p := a.policy.Load()
	return a.covered(ctx) && p.blocksDestination(a.scope, dest)
}

func (a *serviceAdmission) covered(ctx context.Context) bool {
	in := session.InboundFromContext(ctx)
	return in != nil && ((a.scope == "tun" && in.Tag == "tun-in") ||
		(a.scope == "local" && in.Tag == localTag))
}

func (p *serviceAdmissionPolicy) blocksDestination(scope string, dest xnet.Destination) bool {
	if p == nil || len(p.rules) == 0 || dest.Address == nil { return false }
	protocol := dest.Network.SystemString()
	port := uint16(dest.Port)
	var name string
	var ip netip.Addr
	if dest.Address.Family().IsDomain() {
		if scope == "local" {
			name = strings.TrimSuffix(strings.ToLower(dest.Address.Domain()), ".")
			if !validServiceDomain(name) { name = "" }
		}
	} else {
		ip, _ = netip.AddrFromSlice(dest.Address.IP())
		if dest.Address.Family().IsIPv4() { ip = ip.Unmap() }
	}
	for _, rule := range p.rules {
		if rule.matches(name, ip, protocol, port) { return true }
	}
	return false
}

func (r serviceBlock) matches(name string, ip netip.Addr, protocol string, port uint16) bool {
	if len(r.domains) > 0 {
		ok := false
		for _, d := range r.domains {
			if name != "" && (name == d.name || (d.suffix && strings.HasSuffix(name, "."+d.name))) { ok = true; break }
		}
		if !ok { return false }
	}
	if len(r.ips) > 0 {
		ok := false
		for _, p := range r.ips { if ip.IsValid() && p.Contains(ip) { ok = true; break } }
		if !ok { return false }
	}
	if len(r.protocols) > 0 {
		ok := false
		for _, p := range r.protocols { if protocol == p { ok = true; break } }
		if !ok { return false }
	}
	if len(r.ports) > 0 {
		ok := false
		for _, p := range r.ports { if port >= p.first && port <= p.last { ok = true; break } }
		if !ok { return false }
	}
	return true
}

// Fixed TSV, not permissive JSON. Every field and revision is validated
// before publication; failure cannot partially replace the live policy.
func parseServiceAdmission(raw []byte) (int64, string, *serviceAdmissionPolicy, error) {
	bad := func() (int64, string, *serviceAdmissionPolicy, error) { return 0, "", nil, errServicePolicy }
	if len(raw) == 0 || len(raw) > maxServiceAdmissionBytes { return bad() }
	lines := strings.Split(string(raw), "\n")
	if len(lines) > 257 { return bad() }
	h := strings.Split(lines[0], "\t")
	if len(h) != 4 || h[0] != "v1" || (h[3] != "tun" && h[3] != "local") { return bad() }
	expected, err := strconv.ParseInt(h[1], 10, 64)
	if err != nil || expected < 0 || strconv.FormatInt(expected, 10) != h[1] { return bad() }
	revision, err := strconv.ParseInt(h[2], 10, 64)
	if err != nil || revision <= expected || strconv.FormatInt(revision, 10) != h[2] { return bad() }
	p := &serviceAdmissionPolicy{revision: revision}
	for _, line := range lines[1:] {
		f := strings.Split(line, "\t")
		if len(f) != 4 { return bad() }
		values := make([][]string, 4)
		for i, field := range f {
			if field == "-" { continue }
			values[i] = strings.Split(field, ",")
			if len(values[i]) > 32 { return bad() }
			seen := map[string]bool{}
			for _, v := range values[i] {
				if v == "" || seen[v] { return bad() }
				seen[v] = true
			}
		}
		var r serviceBlock
		for _, value := range values[0] {
			if h[3] != "local" || len(value) < 3 || (value[:2] != "f:" && value[:2] != "s:") { return bad() }
			name, suffix := value[2:], value[:2] == "s:"
			if !validServiceDomain(name) || (suffix && !strings.Contains(name, ".")) { return bad() }
			r.domains = append(r.domains, serviceDomain{name, suffix})
		}
		for _, value := range values[1] {
			prefix, err := netip.ParsePrefix(value)
			if err != nil || prefix.Bits() == 0 || prefix.Masked() != prefix { return bad() }
			r.ips = append(r.ips, prefix)
		}
		if (len(r.domains) == 0) == (len(r.ips) == 0) { return bad() }
		for _, value := range values[2] {
			if value != "tcp" && value != "udp" { return bad() }
			r.protocols = append(r.protocols, value)
		}
		for _, value := range values[3] {
			parts := strings.Split(value, "-")
			if len(parts) > 2 { return bad() }
			first, err := strconv.ParseUint(parts[0], 10, 16)
			if err != nil || first == 0 || strconv.FormatUint(first, 10) != parts[0] { return bad() }
			last := first
			if len(parts) == 2 {
				last, err = strconv.ParseUint(parts[1], 10, 16)
				if err != nil || last <= first || strconv.FormatUint(last, 10) != parts[1] { return bad() }
			}
			r.ports = append(r.ports, servicePorts{uint16(first), uint16(last)})
		}
		p.rules = append(p.rules, r)
	}
	return expected, h[3], p, nil
}

func validServiceDomain(name string) bool {
	if len(name) == 0 || len(name) > 253 { return false }
	allNumeric := true
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' { return false }
		for _, c := range label {
			if c >= '0' && c <= '9' { continue }
			allNumeric = false
			if (c < 'a' || c > 'z') && c != '-' { return false }
		}
	}
	return !allNumeric
}

// The comparison worker shares the Xray TUN dispatcher only. Never
// derive scope from an untrusted policy header or a worker payload.
func serviceAdmissionScope(cfg *core.Config, tunIn *tunInbound, worker bool) string {
	for _, in := range cfg.Inbound {
		if in.Tag == "tun-in" && tunIn != nil {
			return "tun"
		}
		if !worker && in.Tag == localTag && tunIn == nil {
			return "local"
		}
	}
	return ""
}

func installInitialAdmission(inst *core.Instance, scope string, initial []byte) error {
	d, ok := inst.GetFeature(routing.DispatcherType()).(*trackingDispatcher)
	if !ok {
		if initial == nil { return nil }
		return fail(KindConfig, "service firewall: dispatcher unavailable")
	}
	d.admission.scope = scope
	if initial != nil {
		if err := d.admission.replace(initial); err != nil {
			return fail(KindConfig, "service firewall: initial policy rejected")
		}
	}
	return nil
}

// Native bridge lifecycle mutex fences the actual instance. A worker
// without initial admission cannot acquire a firewall through an update.
func SetServiceAdmission(raw []byte) error {
	mu.Lock()
	defer mu.Unlock()
	return updateServiceAdmission(current, companion, raw)
}

func updateServiceAdmission(inst *core.Instance, worker coreCompanion, raw []byte) error {
	if inst == nil { return fail(KindContract, "service firewall: core unavailable") }
	d, ok := inst.GetFeature(routing.DispatcherType()).(*trackingDispatcher)
	if !ok { return fail(KindContract, "service firewall: dispatcher unavailable") }
	if worker != nil && (d.admission.scope != "tun" || d.admission.policy.Load() == nil || !worker.running()) {
		return fail(KindContract, "service firewall: worker admission unavailable")
	}
	if err := d.admission.replace(raw); err != nil { return fail(KindContract, "service firewall: unsupported or stale policy") }
	return nil
}
