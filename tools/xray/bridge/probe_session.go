//go:build linux || windows

package bridge

import (
	"errors"
	"time"

	"github.com/xtls/xray-core/core"
)

// ProbeDNS — запрос «. NS» к target через proxy работающего ядра.
// target — https://хост[:порт]/путь (DoH), udp://хост:порт или tcp://хост:порт.
func ProbeDNS(target string, timeout time.Duration) ProbeResult {
	mu.Lock()
	inst := current
	mu.Unlock()
	return probeDNS(inst, target, timeout)
}

// DNSProbeGeneration фиксирует запуск для обычной пробы, включая TUN.
// Допуск к ServiceProbe по-прежнему проверяется отдельно.
func DNSProbeGeneration() int64 {
	mu.Lock()
	defer mu.Unlock()
	if current == nil || serviceProbeExhausted {
		return 0
	}
	return serviceProbeGeneration
}

// ProbeDNSForGeneration выбирает экземпляр атомарно с проверкой поколения.
// Сеть не удерживает mu и не блокирует Stop (D-209).
func ProbeDNSForGeneration(generation int64, target string, timeout time.Duration) ProbeResult {
	mu.Lock()
	inst := current
	valid := inst != nil && generation > 0 && !serviceProbeExhausted && generation == serviceProbeGeneration
	mu.Unlock()
	if !valid {
		return ProbeResult{Outcome: ProbeNotRunning}
	}
	result := probeDNS(inst, target, timeout)
	if DNSProbeGeneration() != generation {
		return ProbeResult{Outcome: ProbeNotRunning}
	}
	return result
}

func probeDNS(inst *core.Instance, target string, timeout time.Duration) ProbeResult {
	if inst == nil {
		return ProbeResult{Outcome: ProbeNotRunning, Err: errors.New("ядро не запущено")}
	}
	if target == localControlTarget {
		return probeLocalControl(inst, timeout)
	}
	return probeProxyDNS(inst, target, timeout)
}
