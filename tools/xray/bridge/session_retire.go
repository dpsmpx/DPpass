//go:build linux || windows

package bridge

import (
	"errors"
	"time"

	"github.com/xtls/xray-core/core"
)

// Входы у штатного Xray закрываются последними. Завершить резолвер
// и локальный вход до разрыва транспортов и каналов диспетчера.
func retireCoreSessions(inst *core.Instance) (<-chan struct{}, error) {
	var pendingDNS <-chan struct{}
	var err error
	if inst != nil {
		err = retireProxyFlows(inst)
		if d, ok := sessionDispatcher(inst); ok {
			if d.resolver != nil {
				dnsErr := d.resolver.retire()
				err = errors.Join(err, dnsErr)
				if dnsErr != nil && d.resolver.MayUseSystemResolver() {
					pendingDNS = d.resolver.lookups.stop()
				}
			}
			if d.local != nil {
				err = errors.Join(err, d.local.Close())
			}
		}
	}
	return pendingDNS, errors.Join(err, retireTransportSession())
}

type pendingProxy struct {
	name    string
	drained <-chan struct{}
}

func waitPendingProxies(pending []pendingProxy) error {
	if len(pending) == 0 {
		return nil
	}
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for _, p := range pending {
		select {
		case <-p.drained:
		case <-timer.C:
			return errors.New("остановка " + p.name + " не подтверждена (D-199)")
		}
	}
	return nil
}
