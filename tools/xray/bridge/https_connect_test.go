//go:build linux || windows

package bridge

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func connectFixture(t *testing.T) *connectPeer {
	t.Helper()
	if err := SetAssetDir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	return loadConnectFixture(t)
}

type connectGuard struct {
	allow bool
	calls atomic.Int32
}

func (g *connectGuard) Protect(int) bool {
	g.calls.Add(1)
	return g.allow
}

func (p *connectPeer) start(t *testing.T, allow bool, outs ...string) *connectGuard {
	t.Helper()
	cfg := []byte(fmt.Sprintf(`{"log":{"loglevel":"none"},"stats":{},
		"policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
		"outbounds":[%s]}`, strings.Join(outs, ",")))
	guard := &connectGuard{allow: allow}
	var protector Protector = guard
	if runtime.GOOS == "windows" {
		protector = nil
	}
	if err := Start(cfg, NoTun, protector); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopConnect(t) })
	return guard
}

func stopConnect(t *testing.T) {
	t.Helper()
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
}

func exchangeConnect(t *testing.T, tag, target string, want bool) {
	t.Helper()
	exchangeConnectOn(t, current, tag, target, want)
}

func TestHTTPSConnectSession(t *testing.T) {
	p := newConnectPeer(t)
	good := p.outbound("proxy", p.Address, "test-password")
	wrong := p.outbound("proxy", p.WrongName, "test-password")
	p.start(t, true, good)
	exchangeConnect(t, "proxy", p.Target, true)
	stopConnect(t)
	if p.accepted.Load() != 1 {
		t.Fatal("нет контрольного запроса")
	}
	if runtime.GOOS != "windows" {
		guard := p.start(t, false, good)
		exchangeConnect(t, "proxy", p.Target, false)
		stopConnect(t)
		if guard.calls.Load() == 0 || p.requests.Load() != 1 {
			t.Errorf("отказ защиты: вызовов %d, запросов %d", guard.calls.Load(), p.requests.Load())
		}
	}
	p.start(t, true, wrong)
	exchangeConnect(t, "proxy", p.Target, false)
	stopConnect(t)
	if p.requests.Load() != 1 {
		t.Errorf("после неверного имени TLS получено запросов %d", p.requests.Load())
	}
	p.start(t, true, good)
	exchangeConnect(t, "proxy", p.OtherTarget, true)
	stopConnect(t)
	if p.accepted.Load() != 2 {
		t.Errorf("после восстановления принято запросов %d", p.accepted.Load())
	}
}

func TestHTTPSConnectALPNBeforeStart(t *testing.T) {
	p := newConnectPeer(t)
	cases := []struct {
		offer string
		valid bool
	}{
		{`[]`, true}, {`["http/1.1"]`, true}, {`["h2"]`, true},
		{`["http/1.1","h2"]`, true}, {`["h2","http/1.1"]`, true},
		{`["h3"]`, false}, {`["h2","h3"]`, false}, {`["h2","h2"]`, false},
		{`["http/1.1","h2","http/1.1"]`, false},
	}
	active := p.outbound("proxy", p.Address, "test-password")
	for _, running := range []bool{false, true} {
		if running {
			p.start(t, true, active)
		}
		for _, tc := range cases {
			p.ALPN = json.RawMessage(tc.offer)
			cfg := []byte(fmt.Sprintf(`{"outbounds":[%s]}`, p.outbound("proxy", p.Address, "test-password")))
			full, err := Validate(cfg)
			if (err == nil) != tc.valid || full != (tc.valid && !running) {
				t.Errorf("ALPN %s: активный сеанс %v, полная проверка %v, ошибка %v", tc.offer, running, full, err)
			}
		}
	}
	if p.sockets.Load() != 0 || p.requests.Load() != 0 {
		t.Fatal("проверка конфигурации обратилась к прокси")
	}
	exchangeConnect(t, "proxy", p.Target, true)
}

func TestHTTPSConnectNoALPN(t *testing.T) {
	p := newNoALPNPeer(t)
	p.ALPN = p.StrictALPN
	p.start(t, true, p.outbound("proxy", p.Address, "test-password"))
	exchangeConnect(t, "proxy", p.Target, false)
	stopConnect(t)
	p.ALPN = json.RawMessage(`["http/1.1"]`)
	p.start(t, true, p.outbound("proxy", p.Address, "test-password"))
	exchangeConnect(t, "proxy", p.Target, true)
	stopConnect(t)
	if p.requests.Load() != 1 {
		t.Fatal("профиль только с h2 передал запрос по HTTP/1.1")
	}
}

func TestHTTPSConnectRoutes(t *testing.T) {
	p := newConnectPeer(t)
	p.start(t, true, p.outbound("proxy", p.Address, "test-password"),
		p.outbound(serviceRouteTag(0), p.WrongName, "test-password"),
		p.outbound(serviceRouteTag(1), p.Address, "wrong-password"))
	exchangeConnect(t, "proxy", p.Target, true)
	exchangeConnect(t, serviceRouteTag(0), p.OtherTarget, false)
	if p.requests.Load() != 1 {
		t.Errorf("второй профиль использовал канал первого, запросов %d", p.requests.Load())
	}
	exchangeConnect(t, serviceRouteTag(1), p.Target, false)
	if p.accepted.Load() != 1 || p.requests.Load() <= 1 {
		t.Errorf("неверный пароль: запросов %d, принято %d", p.requests.Load(), p.accepted.Load())
	}
	exchangeConnect(t, "proxy", p.OtherTarget, true)
	if p.sockets.Load() != 3 {
		t.Errorf("ожидалось по одному физическому подключению на профиль, получено %d", p.sockets.Load())
	}
}

func TestHTTPSConnectStop(t *testing.T) {
	p := newConnectPeer(t)
	good := p.outbound("proxy", p.Address, "test-password")
	p.start(t, true, good)
	checkConnectStop(t, p, current, func() { stopConnect(t) })
	p.start(t, true, good)
	exchangeConnect(t, "proxy", p.Target, true)
	if p.sockets.Load() != 2 {
		t.Fatal("перезапуск не создал новое подключение")
	}
}
