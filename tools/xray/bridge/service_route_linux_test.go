//go:build linux

package bridge

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
)

func TestServiceRouteBookExpiryAndBound(t *testing.T) {
	var book serviceRouteBook
	now := time.Now()
	for i := 0; i < maxServiceRouteRules; i++ {
		if !book.set(fmt.Sprintf("host%d.example", i), 0, time.Second, now) { t.Fatal("failed to fill") }
	}
	if book.set("overflow.example", 1, time.Second, now) { t.Fatal("unbounded leases") }
	if slot, ok := book.get("host1.example", now); !ok || slot != 0 { t.Fatal("missing lease") }
	if _, ok := book.get("host1.example", now.Add(time.Second)); ok { t.Fatal("expired lease") }
	if !book.set("overflow.example", 1, time.Second, now.Add(time.Second)) { t.Fatal("expired rules not pruned") }
	book.clear()
	if _, ok := book.get("overflow.example", now.Add(time.Second)); ok { t.Fatal("clear failed") }
}

func TestServiceRouteRealLocalTLSAndBasePolicy(t *testing.T) {
	setup(t)
	var heads atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		heads.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	config := cfg(fmt.Sprintf(`{"tag":"dppass:local","listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"password","accounts":[{"user":"test","pass":"test"}],"udp":true},"sniffing":{"enabled":true,"destOverride":["tls"],"routeOnly":true}}`, port),
		`"routing":{"domainStrategy":"AsIs","rules":[{"type":"field","domain":["full:block.example"],"outboundTag":"block"},{"type":"field","domain":["full:direct.example"],"outboundTag":"direct"}]}`)
	config = []byte(strings.Replace(string(config), `{"tag": "proxy", "protocol": "freedom"}`, `{"tag":"proxy","protocol":"blackhole"}`, 1))
	config = []byte(strings.Replace(string(config), `{"tag": "block", "protocol": "blackhole"}`,
		fmt.Sprintf(`{"tag":"block","protocol":"blackhole"},{"tag":"direct","protocol":"blackhole"},{"tag":"dppass:service-probe:0","protocol":"freedom","settings":{"redirect":%q}}`, server.Listener.Addr().String()), 1))
	if err := Start(config, NoTun, nil); err != nil { t.Fatal(err) }
	token := ServiceProbeToken()
	if token <= 0 { t.Fatal("missing token") }
	for _, invalid := range []struct{ token int64; host string; slot int; ttl time.Duration }{
		{token+1,"example.com",0,time.Second}, {token,"*.example.com",0,time.Second},
		{token,"example.com",1,time.Second}, {token,"example.com",0,maxServiceRouteLease+time.Second},
	} {
		if SetServiceRoute(invalid.token,invalid.host,invalid.slot,invalid.ttl)==nil { t.Fatal("invalid route accepted") }
	}
	for _, host := range []string{"example.com","block.example","direct.example"} {
		if err := SetServiceRoute(token,host,0,maxServiceRouteLease); err != nil { t.Fatal(err) }
	}
	d := current.GetFeature(routing.DispatcherType()).(*trackingDispatcher)
	router := &serviceRouteRouter{Router:d.router,dispatcher:d}
	pick := func(original, sniffed string, real bool, protocol string) string {
		dest := xnet.TCPDestination(xnet.DomainAddress(original),443)
		target := xnet.TCPDestination(xnet.DomainAddress(sniffed),443)
		in := &session.Inbound{Tag:localTag}
		if real { in.Source = xnet.TCPDestination(xnet.LocalHostIP, 12345) }
		ctx := &routingsession.Context{Inbound:in,Outbound:&session.Outbound{OriginalTarget:dest,Target:dest,RouteTarget:target},Content:&session.Content{Protocol:protocol}}
		route, err := router.PickRoute(ctx)
		if err == common.ErrNoClue { return proxyTag }
		if err != nil { t.Fatal(err) }
		return route.GetOutboundTag()
	}
	if pick("example.com","example.com",true,"tls") != serviceRouteTag(0) ||
		pick("example.com","block.example",true,"tls") != "block" ||
		pick("direct.example","direct.example",true,"tls") != "direct" ||
		pick("example.com","example.com",false,"tls") != proxyTag ||
		pick("example.com","example.com",true,"http") != proxyTag { t.Fatal("incorrect post-sniff routing") }

	request := func(host string) error {
		c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d",port), 2*time.Second)
		if err != nil { return err }
		defer c.Close()
		c.SetDeadline(time.Now().Add(3*time.Second))
		exchange := func(msg, expected []byte) error {
			if _, err := c.Write(msg); err != nil { return err }
			got := make([]byte,len(expected))
			if _, err := io.ReadFull(c,got); err != nil { return err }
			if !bytes.Equal(got,expected) { return fmt.Errorf("SOCKS negotiation failed") }
			return nil
		}
		if err := exchange([]byte{5,1,2}, []byte{5,2}); err != nil { return err }
		if err := exchange([]byte{1,4,'t','e','s','t',4,'t','e','s','t'}, []byte{1,0}); err != nil { return err }
		msg := append([]byte{5,1,0,3,byte(len(host))},[]byte(host)...)
		msg = append(msg,1,187)
		if _, err := c.Write(msg); err != nil { return err }
		head := make([]byte,4)
		if _, err := io.ReadFull(c,head); err != nil { return err }
		if head[0]!=5 || head[1]!=0 { return fmt.Errorf("SOCKS connect failed") }
		size := 0
		switch head[3] { case 1: size=4; case 4: size=16; default: return fmt.Errorf("unexpected SOCKS reply") }
		if _,err := io.ReadFull(c,make([]byte,size+2)); err!=nil { return err }
		tlsConn := tls.Client(c,&tls.Config{ServerName:host,RootCAs:roots,MinVersion:tls.VersionTLS12})
		if err := tlsConn.Handshake(); err != nil { return err }
		_, err = fmt.Fprintf(tlsConn,"HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n",host)
		if err != nil { return err }
		resp,err := io.ReadAll(tlsConn)
		if !bytes.Contains(resp,[]byte("204 No Content")) { return fmt.Errorf("missing candidate reply: %v",err) }
		return nil
	}
	if err := request("example.com"); err != nil { t.Fatal("leased TLS did not use candidate",err) }
	if heads.Load()!=1 || !Running() || ServiceProbeToken()!=token { t.Fatal("session changed") }
	// На Linux статистика splice обновляется после возврата ReadFrom.
	// Ответ TLS уже мог прийти клиенту. Ждём только счётчики этого же сеанса.
	deadline := time.Now().Add(5 * time.Second)
	for {
		up, down, ok := Traffic()
		if !ok || ServiceProbeToken() != token || heads.Load() != 1 {
			t.Fatal("candidate session changed while waiting for traffic")
		}
		if up > 0 && down > 0 {
			break
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("candidate traffic not counted: up=%d down=%d", up, down)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := ClearServiceRoutes(token); err != nil { t.Fatal(err) }
	if err := request("example.com"); err==nil || heads.Load()!=1 { t.Fatal("clear did not restore base") }
	if err := SetServiceRoute(token,"example.com",0,time.Minute); err!=nil { t.Fatal(err) }
	if err := SetServiceAdmission([]byte("v1\t0\t1\tlocal\nf:example.com\t-\ttcp\t443")); err!=nil { t.Fatal(err) }
	if err := request("example.com"); err==nil || heads.Load()!=1 { t.Fatal("admission bypassed") }
}
