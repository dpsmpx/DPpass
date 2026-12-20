//go:build windows

package bridge

// Worker process protection/IPC is not implemented on Windows.
func StartVerifiedWorker(config, payload []byte, executable string, digest []byte, tun Tun, p Protector) error {
	return fail(KindContract, "worker backend unavailable on Windows")
}

func StartVerifiedWorkerWithServiceAdmission(config, payload []byte, executable string, digest []byte, tun Tun, p Protector, initial []byte) error {
	return fail(KindContract, "worker backend unavailable on Windows")
}
