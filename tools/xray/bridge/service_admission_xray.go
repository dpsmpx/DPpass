package bridge

import (
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
)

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
		if initial == nil {
			return nil
		}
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
	if inst == nil {
		return fail(KindContract, "service firewall: core unavailable")
	}
	d, ok := inst.GetFeature(routing.DispatcherType()).(*trackingDispatcher)
	if !ok {
		return fail(KindContract, "service firewall: dispatcher unavailable")
	}
	if worker != nil && (d.admission.scope != "tun" || d.admission.policy.Load() == nil || !worker.running()) {
		return fail(KindContract, "service firewall: worker admission unavailable")
	}
	if err := d.admission.replace(raw); err != nil {
		return fail(KindContract, "service firewall: unsupported or stale policy")
	}
	return nil
}
