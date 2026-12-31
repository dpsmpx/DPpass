//go:build linux

package bridge

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
)

// Назначение, полученное от локального входа, и SNI идут в настоящий
// диспетчер разными путями. Все метки, кроме кандидата, заканчиваются
// заглушками, чтобы ошибка маршрута никогда не открывала внешний сокет.
func testCandidateLocal(t *testing.T, g *socketGuard) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	address := server.Listener.Addr().String()
	start := func(explicit bool) (*core.Instance, func()) {
		t.Helper()
		rule := ""
		if explicit {
			rule = `,{"domain":["full:example.com"],"outboundTag":"proxy"}`
		}
		cfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"stats":{},
          "policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
          "routing":{"domainStrategy":"AsIs","rules":[
             {"domain":["full:block.example"],"outboundTag":"block"},
             {"domain":["full:direct.example"],"outboundTag":"direct"}%s]},
          "outbounds":[{"tag":"proxy","protocol":"blackhole"},
             {"tag":"direct","protocol":"blackhole"},{"tag":"block","protocol":"blackhole"},
             {"tag":"dppass:service-probe:0","protocol":"freedom","settings":{"redirect":%q}}]}`, rule, address)
		return g.startSession(t, cfg, socketPolicy{"tcp", address, false}, true)
	}
	const host = "example.com"
	dest := xnet.TCPDestination(xnet.DomainAddress(host), 443)
	// Контекст локального прокси с уже установленным источником. Читаем
	// настоящий HTTP-ответ поверх TLS и оставляем поток для отзыва.
	dial := func(inst *core.Instance, target xnet.Destination, sni, mode string, want bool) (*tls.Conn, context.Context) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		t.Cleanup(cancel)
		in := &session.Inbound{Tag: localTag, Source: xnet.TCPDestination(xnet.LocalHostIP, 31234)}
		if mode == "no-source" {
			in.Source = xnet.Destination{}
		}
		if mode == "other" {
			in.Tag = "other"
		}
		ctx = session.ContextWithInbound(ctx, in)
		ctx = session.ContextWithContent(ctx, &session.Content{SniffingRequest: session.SniffingRequest{
			Enabled: true, RouteOnly: true, OverrideDestinationForProtocol: []string{"tls"},
		}})
		switch mode {
		case "forced":
			ctx = session.SetForcedOutboundTagToContext(ctx, proxyTag)
		case "probe":
			ctx = context.WithValue(ctx, serviceProbeContextKey{}, true)
		}
		before := len(g.sockets)
		raw, err := core.Dial(ctx, inst, target)
		if err != nil {
			t.Fatal(err)
		}
		unwatch := context.AfterFunc(ctx, func() { _ = raw.Close() })
		t.Cleanup(func() { unwatch(); _ = raw.Close() })
		conn := tls.Client(raw, &tls.Config{ServerName: sni, RootCAs: roots, MinVersion: tls.VersionTLS12})
		err = conn.HandshakeContext(ctx)
		if ctx.Err() != nil {
			t.Fatal("не завершён выбор локального маршрута", mode)
		}
		if !want {
			if err == nil || len(g.sockets) != before {
				t.Fatal("запрещённое перенаправление", mode, target, sni)
			}
			_ = raw.Close()
			return nil, ctx
		}
		if err != nil || len(g.sockets) != before+1 {
			t.Fatal("нет канала кандидата", mode, err)
		}
		if _, err = io.WriteString(conn, "HEAD / HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "HEAD"})
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatal("нет подтверждения TLS")
		}
		return conn, ctx
	}
	checkClosed := func(conn *tls.Conn, ctx context.Context) {
		t.Helper()
		if n, err := conn.Read(make([]byte, 1)); n != 0 || err == nil || ctx.Err() != nil {
			t.Fatal("отзыв локального соединения не подтверждён", err)
		}
	}
	for i, explicit := range []bool{false, true} {
		inst, stop := start(explicit)
		d := inst.Dispatcher.(*trackingDispatcher)
		dial(inst, dest, host, "before", false)
		for _, invalid := range []struct {
			domain string
			slot   int
			ttl    time.Duration
		}{
			{"*.example.com", 0, time.Minute}, {host, 1, time.Minute}, {host, 0, maxServiceRouteLease + time.Second}, {host, -1, time.Second},
		} {
			if err := d.setServiceRoute(invalid.domain, invalid.slot, invalid.ttl, time.Now()); !errors.Is(err, errServiceRoute) {
				t.Fatal("неверное правило принято")
			}
		}
		for _, name := range []string{host, "block.example", "direct.example"} {
			if err := d.setServiceRoute(name, 0, time.Minute, time.Now()); err != nil {
				t.Fatal("отказ временного правила")
			}
		}
		for _, name := range []string{"block.example", "direct.example"} {
			dial(inst, xnet.TCPDestination(xnet.DomainAddress(name), 443), name, "base", false)
		}
		for _, mode := range []string{"forced", "probe", "no-source", "other"} {
			dial(inst, dest, host, mode, false)
		}
		dial(inst, dest, "other.example", "mismatch", false)
		dial(inst, xnet.TCPDestination(xnet.LocalHostIP, 443), host, "ip", false)
		dial(inst, xnet.TCPDestination(dest.Address, 444), host, "port", false)
		SetConnTracking(true)
		t.Cleanup(func() { SetConnTracking(false) })
		live, ctx := dial(inst, dest, host, "leased", true)
		lines, _, skipped := ConnSnapshot()
		if len(lines) != 1 || skipped != 0 || fields(t, lines[0])[7] != serviceRouteTag(0) {
			t.Fatal("в анализатор не попал фактический выход", lines)
		}
		SetConnTracking(false)
		if err := d.setServiceRoute(host, 0, time.Second, time.Now().Add(-time.Second)); err != nil {
			t.Fatal("не задан срок правила")
		}
		dial(inst, dest, host, "expired", false)
		if err := d.setServiceRoute(host, 0, time.Minute, time.Now()); err != nil {
			t.Fatal("не восстановлен маршрут")
		}
		if err := d.admission.replace([]byte("v1\t0\t1\tlocal\nf:example.com\t-\ttcp\t443")); err != nil {
			t.Fatal(err)
		}
		checkClosed(live, ctx)
		if link, err := d.Dispatch(serviceContext(localTag), dest); link != nil || !errors.Is(err, errServiceAdmission) {
			t.Fatal("обход отзыва допуска")
		}
		if err := d.admission.replace([]byte("v1\t1\t2\tlocal")); err != nil {
			t.Fatal(err)
		}
		next, ctx := dial(inst, dest, host, "reopened", true)
		if requests.Load() != int32((i+1)*2) {
			t.Fatal("посторонний запрос к кандидату")
		}
		stop()
		checkClosed(next, ctx)
		if _, ok := d.serviceRoutes.get(host, time.Now()); ok || d.setServiceRoute(host, 0, time.Minute, time.Now()) == nil {
			t.Fatal("правило пережило остановку")
		}
	}
}
