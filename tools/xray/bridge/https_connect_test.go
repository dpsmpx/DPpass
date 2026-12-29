//go:build linux || windows

package bridge

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
)

// Сервер только сверяет CONNECT и меняет контрольный байт. Соединения
// к указанной в запросе цели не создаются.
type connectPeer struct {
	Address, Target, OtherTarget, WrongName string
	PendingTarget                           string
	pending, cancelled, closed              chan struct{}
	ALPN, StrictALPN                        json.RawMessage
	server                                  *httptest.Server
	cert                                    string
	requests, accepted, sockets             atomic.Int32
}

func connectFixture(t *testing.T) *connectPeer {
	t.Helper()
	if err := SetAssetDir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	p := &connectPeer{pending: make(chan struct{}, 1), cancelled: make(chan struct{}, 1), closed: make(chan struct{}, 8)}
	raw := readNetworkFixture(t, "https-connect-session.json")
	if err := json.Unmarshal(raw, p); err != nil || p.Address != "127.0.0.1" {
		t.Fatalf("неверный пример HTTPS CONNECT: %v", err)
	}
	return p
}

func newConnectPeer(t *testing.T) *connectPeer {
	t.Helper()
	p := connectFixture(t)
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("test:test-password"))
	p.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.requests.Add(1)
		if r.ProtoMajor != 2 || r.Method != http.MethodConnect || (r.Host != p.Target && r.Host != p.OtherTarget && r.Host != p.PendingTarget) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Header.Get("Proxy-Authorization") != auth {
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		p.accepted.Add(1)
		if r.Host == p.PendingTarget {
			p.pending <- struct{}{}
			<-r.Context().Done()
			p.cancelled <- struct{}{}
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		var b [1]byte
		for {
			if _, err := io.ReadFull(r.Body, b[:]); err != nil {
				return
			}
			b[0] ^= 71
			if _, err := w.Write(b[:]); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
	}))
	p.server.EnableHTTP2 = true
	p.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	p.server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			p.sockets.Add(1)
		} else if state == http.StateClosed {
			select {
			case p.closed <- struct{}{}:
			default:
			}
		}
	}
	p.server.StartTLS()
	p.trustServer(t)
	return p
}

func (p *connectPeer) trustServer(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		p.server.CloseClientConnections()
		p.server.Close()
	})
	p.cert = filepath.Join(t.TempDir(), "peer.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.server.Certificate().Raw})
	if err := os.WriteFile(p.cert, cert, 0600); err != nil {
		t.Fatal(err)
	}
}

type connectGuard struct {
	allow bool
	calls atomic.Int32
}

func (g *connectGuard) Protect(int) bool {
	g.calls.Add(1)
	return g.allow
}

func (p *connectPeer) outbound(tag, name, password string) string {
	return fmt.Sprintf(`{"tag":%q,"protocol":"http","settings":{"address":%q,"port":%d,"user":"test","pass":%q},
		"streamSettings":{"network":"raw","security":"tls","tlsSettings":{"alpn":%s,"serverName":%q,
		"certificates":[{"usage":"verify","certificateFile":%q}]}}}`, tag, p.Address, p.server.Listener.Addr().(*net.TCPAddr).Port, password, p.ALPN, name, p.cert)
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
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	dest, err := xnet.ParseDestination("tcp:" + target)
	if err != nil {
		t.Fatal(err)
	}
	c, err := core.Dial(session.SetForcedOutboundTagToContext(ctx, tag), current, dest)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	interrupt := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer interrupt()
	var reply [1]byte
	if _, err = c.Write([]byte{31}); err == nil {
		_, err = io.ReadFull(c, reply[:])
	}
	if ctx.Err() != nil || (err == nil) != want || (want && reply[0] != 31^71) {
		t.Errorf("результат CONNECT для %s: ожидался успех %t, ответ %d, ошибка %v", tag, want, reply[0], err)
	}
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
	p := connectFixture(t)
	p.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.requests.Add(1)
		if r.ProtoMajor != 1 || r.Method != http.MethodConnect || r.Host != p.Target || r.TLS.NegotiatedProtocol != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		// Приветствие цели пришло вместе с ответом на CONNECT.
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\nX")
		var b [1]byte
		_, _ = io.ReadFull(conn, b[:])
	}))
	p.server.TLS = &tls.Config{NextProtos: []string{}}
	p.server.StartTLS()
	p.trustServer(t)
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
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	wait := func(ch <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-ch:
		case <-ctx.Done():
			t.Fatalf("тайм-аут: %s", what)
		}
	}
	open := func(target string) net.Conn {
		t.Helper()
		dest, err := xnet.ParseDestination("tcp:" + target)
		if err != nil {
			t.Fatal(err)
		}
		c, err := core.Dial(ctx, current, dest)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		context.AfterFunc(ctx, func() { _ = c.Close() })
		if _, err := c.Write([]byte{7}); err != nil {
			t.Fatal(err)
		}
		return c
	}
	// Два незакрытых запроса на одном соединении. Первый уже передаёт
	// данные, второй ждёт заголовки ответа прокси.
	active := open(p.Target)
	var b [1]byte
	if _, err := io.ReadFull(active, b[:]); err != nil || b[0] != 7^71 {
		t.Fatalf("нет первого ответа: %v", err)
	}
	pending := open(p.PendingTarget)
	wait(p.pending, "начало CONNECT")
	exchangeConnect(t, "proxy", p.OtherTarget, true)
	if p.sockets.Load() != 1 || p.accepted.Load() != 3 {
		t.Fatalf("нет совместного использования HTTP/2 в профиле: сокетов %d, запросов %d", p.sockets.Load(), p.accepted.Load())
	}
	stopConnect(t)
	wait(p.cancelled, "отмена CONNECT")
	wait(p.closed, "закрытие сокета")
	for _, conn := range []net.Conn{active, pending} {
		if _, err := conn.Read(b[:]); err == nil || ctx.Err() != nil {
			t.Fatalf("после Stop прежний поток не завершён: %v", err)
		}
	}
	p.start(t, true, good)
	exchangeConnect(t, "proxy", p.Target, true)
	if p.sockets.Load() != 2 {
		t.Fatal("перезапуск не создал новое подключение")
	}
}
