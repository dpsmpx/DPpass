//go:build windows

package bridge

import (
	"fmt"
	"slices"

	"github.com/xtls/xray-core/proxy/tun"
	"github.com/xtls/xray-core/transport/internet"
)

// Windows (D-97): адаптер Wintun создаёт и настраивает сам вход TUN ядра,
// fd у платформы нет. Сокеты ядра к физическому интерфейсу привязывает
// хук, который вход TUN ставит при каждом запуске с autoOutboundsInterface
// и не снимает (docs/research/WINDOWS_SHELL.md, §2.4). Мост помнит длину
// списка хуков до запуска и возвращает её после остановки, иначе хуки
// копились бы с каждым кандидатом плана и переподключением.

// checkTun — договор вызова Start: fd и защитника на Windows нет.
func checkTun(_ *tunInbound, tun Tun, p Protector) error {
	switch {
	case tun.FD >= 0:
		return fail(KindContract, "передан fd TUN, а на Windows адаптер создаёт ядро")
	case p != nil:
		return fail(KindContract, "передан защитник сокетов, а на Windows сокеты ядра привязывает его вход TUN")
	}
	return nil
}

// installHook: своего хука на Windows нет.
func installHook() error { return nil }

// DesyncStats: эксперимента с началом соединения (D-116) на Windows нет —
// он на vmsplice и splice Linux; компилятор его там не собирает.
func DesyncStats() (applied, skipped int64) { return 0, 0 }

func attachTun(Tun) (int, error) { return -1, nil }

func detachTun(int, Tun) {}

// Personal relay socket ownership exists only on Linux/Android.
func retirePersonalRelay() {}

// The Linux transport owner needs an alternative system dialer. Wintun
// registers controllers on Xray's default dialer on every startup.
func tagTransportSocket(*internet.StreamConfig, uint64) error { return nil }
func activateTransportSession(uint64)                         {}
func retireTransportSession() error                           { return nil }
func guardStreamDial(dial streamDial) streamDial              { return dial }

// hooks — длина internet.Controllers до запуска: её возвращает disarmSessionSockets.
// Под mu моста: Start и Stop идут под ней.
var hooks = -1

func armSockets(Protector) {
	internet.ControllersLock.Lock()
	hooks = len(internet.Controllers)
	internet.ControllersLock.Unlock()
}

func disarmSessionSockets(pendingDNS <-chan struct{}) {
	if hooks < 0 {
		return
	}
	mark := hooks
	hooks = -1
	trim := func() {
		internet.ControllersLock.Lock()
		internet.Controllers = trimHooks(internet.Controllers, mark)
		internet.ControllersLock.Unlock()
	}
	if pendingDNS == nil {
		trim()
		return
	}
	// localdns.Client читает список без ControllersLock. После тайм-аута
	// D-199 новый запуск запрещён, но поиск ещё может открыть сокет.
	go func() {
		<-pendingDNS
		trim()
	}()
}

func clearTunEnv() error { return nil }

// tunName — имя адаптера (XrayBackend.TUN_NAME): по нему ядро открывает или
// создаёт адаптер Wintun, а GUID выводит из имени.
const tunName = "dppass0"

// checkTunFields — вход TUN Windows настраивает систему сам (D-97), и мост
// пропускает только то, что пишет компилятор DPpass: своё имя, адреса,
// маршруты и DNS, привязку сокетов ядра (по маршрутам — "auto", или к
// интерфейсу сети устройства раздачи, D-102) и оба фильтра WFP. Без
// маршрутов или без фильтра «dns» трафик и DNS шли бы мимо TUN; без
// привязки или с привязкой к самому адаптеру сокеты ядра ушли бы в свой же
// TUN — петля.
func checkTunFields(tag string, tc *tun.Config) error {
	switch {
	case tc.Name != tunName:
		return fmt.Errorf("мост: вход TUN %q с адаптером %q, а не %q (D-97)", tag, tc.Name, tunName)
	case len(tc.Gateway) == 0 || len(tc.DNS) == 0 || len(tc.AutoSystemRoutingTable) == 0:
		return fmt.Errorf("мост: вход TUN %q без адресов, DNS или маршрутов — трафик шёл бы мимо TUN (D-97)", tag)
	case tc.AutoOutboundsInterface == "" || tc.AutoOutboundsInterface == tunName:
		return fmt.Errorf("мост: вход TUN %q без привязки сокетов ядра к физическому интерфейсу (autoOutboundsInterface %q) — петля через свой TUN (D-97, D-102)", tag, tc.AutoOutboundsInterface)
	case !hasRequiredWfpFilters(tc.AutoSystemWfpBlockLeak):
		return fmt.Errorf("мост: вход TUN %q без полного набора фильтров WFP dns и misconfigtun — утечка DNS и IPv6 мимо TUN (D-97)", tag)
	}
	return nil
}

func hasRequiredWfpFilters(filters []string) bool {
	required, err := tun.ExpandWfpBlockLeak([]string{"dns", "misconfigtun"})
	if err != nil {
		return false
	}
	for _, filter := range required {
		if !slices.Contains(filters, filter) {
			return false
		}
	}
	return true
}
