//go:build linux || windows

// Package bridge — ядро Xray внутри процесса DPpass (D-25): проверка,
// запуск и остановка единственного экземпляра, защита его сокетов от
// петли через TUN и счётчики трафика.
//
// Здесь только Go: мост проверяется `go test` на хосте, а экспорт JNI
// (пакет jni) — тонкая обёртка над ним. Факты о Xray 26.9.30, на которых
// держится код, — docs/research/BACKEND_STRATEGY.md, §6.
//
// Одно ядро на процесс: хуки сокетов, fd TUN (переменная окружения) и
// системный dialer у Xray глобальны. Поэтому всё состояние моста —
// переменные пакета под одной блокировкой.
//
// Платформенное — в своих файлах (D-97): на Android и Linux TUN открывает
// платформа и отдаёт fd, сокеты ядра выводит из туннеля защитник
// (platform_linux.go, protect.go); на Windows адаптер Wintun создаёт сам
// вход TUN ядра, а сокеты привязывает к физическому интерфейсу
// (platform_windows.go).
package bridge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/infra/conf/serial"

	// Регистрируем обработчики встроенного ядра Xray (D-135). Пакет conf
	// загружает конфигурацию, отдельный CLI проверяет эталоны компилятора.
	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/dns"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/policy"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/app/router"
	_ "github.com/xtls/xray-core/app/stats"
	_ "github.com/xtls/xray-core/transport/internet/httpupgrade"
	_ "github.com/xtls/xray-core/transport/internet/reality"
	_ "github.com/xtls/xray-core/transport/internet/splithttp"
	_ "github.com/xtls/xray-core/transport/internet/tagged/taggedimpl"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/udp"
	_ "github.com/xtls/xray-core/transport/internet/websocket"
)

// Kind — вид отказа. Числа — договор с engine.xray.XrayFailure.Kind (Kotlin).
type Kind uint8

const (
	// KindConfig — конфигурация не собрана, не прошла политику моста или не принята ядром.
	KindConfig Kind = 1
	// KindStart — конфигурация принята, но ядро не запустилось (или не остановилось).
	KindStart Kind = 2
	// KindRunning — ядро уже запущено: сначала Stop.
	KindRunning Kind = 3
	// KindContract — нарушен договор вызова: fd, MTU, защитник, каталог геоданных.
	KindContract Kind = 4
	// KindCleanup — native retirement is unconfirmed (5 is JNI partial).
	KindCleanup Kind = 6
)

// Error — отказ моста. Текст ядра может содержать адреса и ключи из
// конфигурации: вызывающий редактирует его, прежде чем показать.
type Error struct {
	Kind Kind
	Err  error
}

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

func fail(kind Kind, format string, args ...any) *Error {
	return &Error{Kind: kind, Err: fmt.Errorf(format, args...)}
}

// Tun — вход TUN: fd платформы и MTU. FD < 0 — без fd: без TUN, а на
// Windows — и с TUN, адаптер которого создаёт ядро (D-97).
type Tun struct {
	FD  int
	MTU int
}

// NoTun — запуск без TUN (хост: тесты и проверки).
var NoTun = Tun{FD: -1}

var (
	mu       sync.Mutex
	current  *core.Instance
	uplink   stats.Counter
	downlink stats.Counter
	assets   string
	companion coreCompanion // retained until worker shutdown is confirmed
	cleanupUncertain error // sticky: a failed core.Close cannot prove retirement
)

// Счётчики исходящего proxy: TrafficStats DPpass — трафик через сервер (D-25).
const (
	uplinkCounter   = "outbound>>>proxy>>>traffic>>>uplink"
	downlinkCounter = "outbound>>>proxy>>>traffic>>>downlink"
)

// Version — версия ядра, вкомпилированного в мост (сверяется с XrayBackend.VERSION).
func Version() string { return core.Version() }

// SetAssetDir задаёт каталог геоданных (geoip.dat, geosite.dat). Без
// него Xray искал бы их рядом с исполняемым файлом и в системных
// каталогах — в чужих данных. Обязателен до Validate и Start.
func SetAssetDir(dir string) error {
	if dir == "" {
		return fail(KindContract, "пустой каталог геоданных")
	}
	mu.Lock()
	defer mu.Unlock()
	if current != nil || companion != nil || cleanupUncertain != nil {
		return fail(KindRunning, "каталог геоданных не меняется у запущенного ядра")
	}
	if err := os.Setenv(platform.AssetLocation, dir); err != nil {
		return &Error{Kind: KindContract, Err: err}
	}
	assets = dir
	return nil
}

// Validate проверяет конфигурацию без запуска. full=false — проверка
// неполная: ядро запущено, и второй core.New подменил бы ему системный
// dialer (BACKEND_STRATEGY.md, §6), поэтому проверены только сборка и
// политика моста, а полная проверка будет при запуске.
func Validate(config []byte) (full bool, err error) {
	cfg, _, err := build(config)
	if err != nil {
		return false, err
	}
	mu.Lock()
	defer mu.Unlock()
	if assets == "" {
		return false, fail(KindContract, "каталог геоданных не задан (SetAssetDir)")
	}
	if current != nil || companion != nil || cleanupUncertain != nil {
		return false, nil
	}
	inst, err := core.New(cfg)
	if err != nil {
		return false, &Error{Kind: KindConfig, Err: err}
	}
	if err := inst.Close(); err != nil {
		return false, quarantineCleanup(err)
	}
	return true, nil
}

// Start запускает ядро. На Android и Linux защитник p получает каждый
// исходящий сокет ядра до соединения; его отказ делает сокет непригодным
// (protect.go). С TUN защитник обязателен; без TUN и без защитника сокеты
// не трогаются. На Windows защитника нет: сокеты привязывает ядро (D-97).
func Start(config []byte, tun Tun, p Protector) error {
	return startCore(config, tun, p, nil)
}

// StartWithServiceAdmission installs an explicitly supplied session-local
// policy before core.Start can open listeners or accept TUN dispatches.
// Never retry without the policy after an error.
func StartWithServiceAdmission(config []byte, tun Tun, p Protector, policy []byte) error {
	if len(policy) == 0 {
		return fail(KindConfig, "service firewall: missing initial policy")
	}
	return startCoreWithAdmission(config, tun, p, nil, policy)
}

// coreCompanion is an internal platform-owned backend generation. All methods
// are called under mu; no subscription can construct or select it.
type coreCompanion interface {
	newCore(*core.Config) (*core.Instance, error)
	retire()
	stop() error
	running() bool
}

func startCore(config []byte, tun Tun, p Protector, next coreCompanion) error {
	return startCoreWithAdmission(config, tun, p, next, nil)
}

func startCoreWithAdmission(config []byte, tun Tun, p Protector, next coreCompanion, initial []byte) error {
	cfg, tunIn, err := build(config)
	if err != nil {
		return err
	}
	if err := checkTun(tunIn, tun, p); err != nil {
		return err
	}
	// Derive the supported scope from validated inbounds; never trust the
	// policy header to select an inbound or broaden coverage.
	scope := serviceAdmissionScope(cfg, tunIn, next != nil)
	if initial != nil {
		expected, requested, _, err := parseServiceAdmission(initial)
		if err != nil || expected != 0 || scope == "" || requested != scope {
			return fail(KindConfig, "service firewall: invalid initial policy or scope")
		}
	}
	if err := installHook(); err != nil {
		return &Error{Kind: KindStart, Err: err}
	}

	mu.Lock()
	defer mu.Unlock()
	if assets == "" {
		return fail(KindContract, "каталог геоданных не задан (SetAssetDir)")
	}
	if current != nil || companion != nil || cleanupUncertain != nil {
		return fail(KindRunning, "ядро уже запущено; сначала Stop")
	}
	coreFD, err := attachTun(tun)
	if err != nil {
		return &Error{Kind: KindStart, Err: err}
	}
	if err := beginTransportSession(cfg); err != nil {
		return rollbackCoreStart(nil, coreFD, tun, &Error{Kind: KindConfig, Err: err})
	}
	// Учёт соединений (D-106): обёртка диспетчера — всегда, учёт — по SetConnTracking.
	var inst *core.Instance
	if next == nil {
		inst, err = core.New(withConnTracking(cfg))
	} else {
		companion = next
		inst, err = next.newCore(cfg)
	}
	if err != nil {
		return rollbackCoreStart(inst, coreFD, tun, &Error{Kind: KindConfig, Err: err})
	}
	sm, _ := inst.GetFeature(stats.ManagerType()).(stats.Manager)
	var up, down stats.Counter
	if sm != nil {
		up, down = sm.GetCounter(uplinkCounter), sm.GetCounter(downlinkCounter)
	}
	if up == nil || down == nil {
		return rollbackCoreStart(inst, coreFD, tun, fail(KindConfig, "нет счётчиков исходящего proxy (stats и policy.system.statsOutbound*): конфигурация собрана не компилятором DPpass"))
	}
	// Publish only to this instance, before any inbound is started.
	// An unavailable dispatcher or rejected revision cannot open listeners.
	if next == nil || initial != nil {
		if err := installInitialAdmission(inst, scope, initial); err != nil {
			return rollbackCoreStart(inst, coreFD, tun, err)
		}
	}
	// Защитник — до Start: исходящие соединения могут начаться сразу.
	armSockets(p)
	if err := inst.Start(); err != nil {
		return rollbackCoreStart(inst, coreFD, tun, &Error{Kind: KindStart, Err: err})
	}
	if next != nil && !next.running() {
		return rollbackCoreStart(inst, coreFD, tun, fail(KindStart, "worker generation retired during startup"))
	}
	current, uplink, downlink = inst, up, down
	advanceServiceProbeGeneration()
	return nil
}

// rollbackCoreStart is called under mu. A failed worker Stop must not make
// the bridge available for a second core (including ordinary Xray Start).
func rollbackCoreStart(inst *core.Instance, coreFD int, tun Tun, cause error) error {
	if companion != nil {
		companion.retire()
	}
	retirePersonalRelay()
	pendingDNS, closeErr := retireCoreSessions(inst)
	if inst != nil {
		closeErr = errors.Join(closeErr, inst.Close())
	}
	disarmSessionSockets(pendingDNS)
	detachTun(coreFD, tun)
	unsetErr := clearTunEnv()
	stopErr := stopCompanion()
	if closeErr != nil || unsetErr != nil {
		return quarantineCleanup(errors.Join(cause, closeErr, unsetErr, stopErr))
	}
	if stopErr != nil {
		return &Error{Kind: KindStart, Err: errors.Join(cause, stopErr)}
	}
	return cause
}

// Called under mu. A second Stop on an empty current pointer cannot
// prove that a previous failing core.Close actually retired all workers.
func quarantineCleanup(err error) error {
	if cleanupUncertain == nil {
		cleanupUncertain = &Error{Kind: KindCleanup, Err: err}
	}
	return cleanupUncertain
}

func stopCompanion() error {
	if companion == nil {
		return nil
	}
	if err := companion.stop(); err != nil {
		return err
	}
	companion = nil
	return nil
}

// Stop останавливает ядро; без запущенного — ничего не делает. fd TUN
// платформы ядро не закрывает: на Android вход TUN его не трогает
// (BACKEND_STRATEGY.md, §6), на Linux ядро закрывает свою копию
// (tunfd_desktop.go). Платформа закрывает свой fd после Stop. На Windows
// с ядром уходит и его адаптер Wintun (D-97).
func Stop() error {
	mu.Lock()
	defer mu.Unlock()
	if current == nil && companion == nil {
		return cleanupUncertain
	}
	if companion != nil {
		companion.retire()
	}
	retirePersonalRelay()
	pendingDNS, err := retireCoreSessions(current)
	if current != nil {
		if serviceProbeCancel != nil { serviceProbeCancel() }
		err = errors.Join(err, current.Close())
		current, uplink, downlink = nil, nil, nil
	}
	// Deny new sockets before releasing the companion's ownership.
	disarmSessionSockets(pendingDNS)
	unsetErr := clearTunEnv()
	stopErr := stopCompanion()
	if err != nil || unsetErr != nil {
		return quarantineCleanup(errors.Join(err, unsetErr, stopErr))
	}
	if stopErr != nil {
		return &Error{Kind: KindStart, Err: stopErr}
	}
	return cleanupUncertain
}

// Occupied includes a retained worker whose exit is not confirmed.
func Occupied() bool {
	mu.Lock()
	defer mu.Unlock()
	return current != nil || companion != nil || cleanupUncertain != nil
}

// Running — запущено ли ядро.
func Running() bool {
	mu.Lock()
	defer mu.Unlock()
	return current != nil && (companion == nil || companion.running())
}

// Traffic — байты через исходящий proxy с запуска; ok=false — ядро не запущено.
func Traffic() (up, down int64, ok bool) {
	mu.Lock()
	defer mu.Unlock()
	if current == nil {
		return 0, 0, false
	}
	up, down = uplink.Value(), downlink.Value()
	if sm, _ := current.GetFeature(stats.ManagerType()).(stats.Manager); sm != nil {
		for i := 0; i < 4; i++ {
			u, d := serviceOutboundTraffic(sm, serviceRouteTag(i))
			up += u
			down += d
		}
	}
	return up, down, true
}

func serviceOutboundTraffic(sm stats.Manager, tag string) (up, down int64) {
	if c := sm.GetCounter("outbound>>>"+tag+">>>traffic>>>uplink"); c != nil { up = c.Value() }
	if c := sm.GetCounter("outbound>>>"+tag+">>>traffic>>>downlink"); c != nil { down = c.Value() }
	return
}

// DisplayTraffic aggregates terminal user-data outbounds for the home screen.
// Include alternative proxy slots exactly once, like main proxy traffic.
// Internal dialers and DNS outbounds are not added twice.
func DisplayTraffic() (up, down int64, ok bool) {
    mu.Lock()
    defer mu.Unlock()
    if current == nil { return 0, 0, false }
    sm, _ := current.GetFeature(stats.ManagerType()).(stats.Manager)
    if sm == nil { return 0, 0, false }
    for _, tag := range []string{"proxy", "direct", "dppass:direct-split", "dppass:direct-share", serviceRouteTag(0), serviceRouteTag(1), serviceRouteTag(2), serviceRouteTag(3)} {
        if c := sm.GetCounter("outbound>>>"+tag+">>>traffic>>>uplink"); c != nil { up += c.Value() }
        if c := sm.GetCounter("outbound>>>"+tag+">>>traffic>>>downlink"); c != nil { down += c.Value() }
    }
    return up, down, true
}

// build разбирает JSON, собирает конфигурацию и применяет политику моста.
func build(config []byte) (*core.Config, *tunInbound, error) {
	if len(config) == 0 {
		return nil, nil, fail(KindConfig, "пустая конфигурация")
	}
	jc, err := serial.DecodeJSONConfig(bytes.NewReader(config))
	if err != nil {
		return nil, nil, &Error{Kind: KindConfig, Err: err}
	}
	if err := checkConfigInput(jc); err != nil {
		return nil, nil, err
	}
	upstream, err := prepareUpstreamHysteria(jc)
	if err != nil {
		return nil, nil, &Error{Kind: KindConfig, Err: err}
	}
	socks4, err := prepareSocks4(jc)
	if err != nil {
		return nil, nil, &Error{Kind: KindConfig, Err: err}
	}
	if upstream != nil && socks4 != nil {
		return nil, nil, fail(KindConfig, "мост: два дополнительных исходящих proxy")
	}
	if socks4 != nil {
		upstream = socks4
	}
	cfg, err := jc.Build()
	if err != nil {
		return nil, nil, &Error{Kind: KindConfig, Err: err}
	}
	if upstream != nil {
		for _, outbound := range cfg.Outbound {
			if outbound.Tag == "proxy" {
				outbound.ProxySettings = upstream
			}
		}
	}
	tunIn, err := checkPolicy(cfg)
	if err != nil {
		return nil, nil, &Error{Kind: KindConfig, Err: err}
	}
	if err := prepareHTTPSConnect(cfg); err != nil {
		return nil, nil, &Error{Kind: KindConfig, Err: err}
	}
	return cfg, tunIn, nil
}

// Build upstream applies environment values before the protobuf policy can
// examine it. Executable configuration must be refused at the input boundary.
func checkConfigInput(config *conf.Config) error {
	if len(config.Env) != 0 || config.Geodata != nil {
		return fail(KindConfig, "мост: настройки среды и загрузка геоданных запрещены (D-132)")
	}
	if (config.DNSConfig != nil && config.DNSConfig.Script != "") ||
		(config.RouterConfig != nil && config.RouterConfig.Script != "") {
		return fail(KindConfig, "мост: исполняемые настройки DNS и маршрутизации запрещены (D-132)")
	}
	checkStream := func(stream *conf.StreamConfig) error {
		if stream == nil {
			return nil
		}
		for _, xhttp := range []*conf.SplitHTTPConfig{stream.XHTTPSettings, stream.SplitHTTPSettings} {
			if err := checkXHTTPInput(xhttp); err != nil {
				return err
			}
		}
		if stream.FinalMask == nil {
			return nil
		}
		if len(stream.FinalMask.Tcp) != 0 {
			return fail(KindConfig, "мост: параметры маски TCP не поддерживаются (D-132)")
		}
		for _, mask := range stream.FinalMask.Udp {
			if mask.Type != "salamander" && mask.Type != "udphop" {
				return fail(KindConfig, "мост: допустимы только маски UDP из IR (D-132)")
			}
		}
		return nil
	}
	for _, inbound := range config.InboundConfigs {
		if err := checkStream(inbound.StreamSetting); err != nil {
			return err
		}
	}
	for _, outbound := range config.OutboundConfigs {
		if err := checkStream(outbound.StreamSetting); err != nil {
			return err
		}
		if outbound.Protocol == "hysteria" {
			if err := checkHysteriaStream(outbound.StreamSetting); err != nil {
				return err
			}
		}
	}
	return nil
}

// Xray 26.11.9 заменяет параметры XHTTP содержимым extra при Build.
// Отдельный транспорт загрузки не входит в IR и не получил бы номер
// сеанса от моста. Нулевое начало непустого диапазона приводит к panic
// в packet-up уже после успешной проверки конфигурации ядром.
func checkXHTTPInput(cfg *conf.SplitHTTPConfig) error {
	if cfg == nil {
		return nil
	}
	if cfg.Extra != nil {
		var extra conf.SplitHTTPConfig
		if err := json.Unmarshal(cfg.Extra, &extra); err != nil {
			return fail(KindConfig, "мост: некорректные параметры extra XHTTP (D-132)")
		}
		cfg = &extra
	}
	if cfg.DownloadSettings != nil {
		return fail(KindConfig, "мост: отдельный транспорт загрузки XHTTP не поддерживается (D-132)")
	}
	size := cfg.ScMaxEachPostBytes
	if size.From < 0 || (size.From == 0 && size.To != 0) {
		return fail(KindConfig, "мост: размер отправки XHTTP должен быть положительным (D-132)")
	}
	return nil
}
