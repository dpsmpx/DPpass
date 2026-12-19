//go:build linux

package bridge

import (
	"strconv"
	"testing"
	"time"
)

func TestDNSProbeGeneration(t *testing.T) {
	setup(t)
	start := func() int64 {
		t.Helper()
		if err := Start(cfg(""), NoTun, nil); err != nil {
			t.Fatal(err)
		}
		return DNSProbeGeneration()
	}
	check := func(id int64, want ProbeOutcome) {
		t.Helper()
		// Только проверка контракта, без сетевого обмена.
		if got := ProbeDNSForGeneration(id, "bad://invalid", time.Second); got.Outcome != want {
			t.Fatalf("поколение %d: %+v, ожидалось %v", id, got, want)
		}
	}
	if DNSProbeGeneration() != 0 {
		t.Fatal("поколение без ядра")
	}
	first := start()
	check(0, ProbeNotRunning)
	check(first, ProbeContract)
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
	check(first, ProbeNotRunning)
	second := start()
	check(first, ProbeNotRunning)
	check(second, ProbeContract)
}

// Ответ задержан до остановки ядра. Запрос не должен удерживать mu до таймаута.
func TestDNSProbeGenerationStopDuringQuery(t *testing.T) {
	startProxy(t)
	received := make(chan struct{}, 1)
	release := make(chan struct{})
	port := udpDNS(t, func(q []byte) []byte {
		select {
		case received <- struct{}{}:
		default:
		}
		<-release
		return answerTo(q)
	})
	generation := DNSProbeGeneration()
	done := make(chan ProbeResult, 1)
	go func() {
		done <- ProbeDNSForGeneration(generation, "udp://127.0.0.1:"+strconv.Itoa(port), 5*time.Second)
	}()
	select {
	case <-received:
	case <-time.After(4 * time.Second):
		close(release)
		t.Fatal("локальный DNS не получил запрос")
	}
	err := Stop()
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	if got := <-done; got.Outcome != ProbeNotRunning || got.Received != 0 || got.Err != nil {
		t.Fatalf("принят результат остановленного ядра: %+v", got)
	}
}
