//go:build linux || windows

package bridge

import "time"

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
	d, ok := sessionDispatcher(inst)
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
	d, ok := sessionDispatcher(inst)
	if !ok {
		return errServiceRoute
	}
	d.serviceRoutes.clear()
	return nil
}
