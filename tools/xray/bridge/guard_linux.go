//go:build linux

package bridge

var guardEpoch uint64

func setGuard(p Protector) {
	guardMu.Lock()
	replaceGuardLocked(p)
	guardMu.Unlock()
}

// Called with guardMu held. Close the exact admitted relay socket rather
// than waiting for its peer or for a possibly unsuccessful core.Close.
func replaceGuardLocked(p Protector) {
	guard = p
	guardEpoch++
	if relaySocket != nil {
		_ = relaySocket.Close()
		relaySocket = nil
	}
}

// Ordinary VPN shutdown is unchanged; only the personal relay owns
// this additional socket and must unblock its readers before core.Close.
func retirePersonalRelay() {
	guardMu.Lock()
	defer guardMu.Unlock()
	if _, ok := guard.(PersonalRelayProtector); ok {
		replaceGuardLocked(denyAll{})
	}
}

func installHook() error { return installProtectedDialer(installDesyncDialer) }
