package bridge

import (
	"context"
	"errors"
	"sync"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

func serviceContext(tag string) context.Context {
	return session.ContextWithInbound(context.Background(), &session.Inbound{Tag: tag})
}

func TestServiceAdmissionAtomicRevisionAndScope(t *testing.T) {
	a := &serviceAdmission{scope: "local"}
	if err := a.replace([]byte("v1\t0\t1\tlocal\ns:example.org\t-\ttcp\t443\n-\t203.0.113.0/24\tudp\t1-100")); err != nil { t.Fatal(err) }
	local := serviceContext(localTag)
	dest := func(name string, port xnet.Port) xnet.Destination { return xnet.TCPDestination(xnet.ParseAddress(name), port) }
	if !a.blocks(local, dest("video.example.org", 443)) || !a.blocks(local, dest("example.org", 443)) { t.Fatal("suffix not denied") }
	if a.blocks(local, dest("notexample.org", 443)) || a.blocks(local, dest("example.org", 80)) ||
		a.blocks(serviceContext("tun-in"), dest("example.org", 443)) || a.blocks(context.Background(), dest("example.org", 443)) {
		t.Fatal("unrelated flow denied")
	}
	if !a.blocks(local, xnet.UDPDestination(xnet.ParseAddress("203.0.113.7"), 53)) ||
		a.blocks(local, dest("203.0.113.7", 53)) { t.Fatal("IP/protocol mismatch") }
	for _, invalid := range []string{
		"v1\t0\t2\tlocal", "v1\t1\t2\ttun", "v1\t1\t2\tlocal\n-\t0.0.0.0/0\t-\t-",
		"v1\t1\t2\tlocal\nf:example.org\t203.0.113.0/24\t-\t-",
		"v1\t1\t2\tlocal\n-\t-\ttcp\t443", "v1\t1\t2\tlocal\nf:example.org\t-\t-\t0",
	} {
		if a.replace([]byte(invalid)) == nil || !a.blocks(local, dest("example.org", 443)) { t.Fatal("invalid update changed old policy") }
	}
	if err := a.replace([]byte("v1\t1\t2\tlocal")); err != nil || a.blocks(local, dest("example.org", 443)) { t.Fatal("clear failed", err) }
}

func TestServiceAdmissionDispatchIndependentOfTracking(t *testing.T) {
	d := &trackingDispatcher{}
	d.admission.scope = "tun"
	if err := d.admission.replace([]byte("v1\t0\t1\ttun\n-\t2001:db8::/32\t-\t-")); err != nil { t.Fatal(err) }
	ctx := serviceContext("tun-in")
	dest := xnet.TCPDestination(xnet.ParseAddress("2001:db8::1"), 443)
	// No inner dispatcher exists: denial must occur before forwarding,
	// regardless of global analyzer setting.
	if link, err := d.Dispatch(ctx, dest); link != nil || !errors.Is(err, errServiceAdmission) { t.Fatal("denial did not intercept dispatch") }
	if err := d.admission.replace([]byte("v1\t1\t2\ttun\nf:example.org\t-\t-\t-")); err == nil { t.Fatal("TUN domain admitted") }
}

func TestServiceAdmissionConcurrentUpdates(t *testing.T) {
	a := &serviceAdmission{scope: "local"}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx := serviceContext(localTag)
			dest := xnet.TCPDestination(xnet.ParseAddress("example.org"), 443)
			for j := 0; j < 1000; j++ { a.blocks(ctx, dest) }
		}()
	}
	if err := a.replace([]byte("v1\t0\t1\tlocal\nf:example.org\t-\t-\t-")); err != nil { t.Fatal(err) }
	if err := a.replace([]byte("v1\t1\t2\tlocal")); err != nil { t.Fatal(err) }
	wg.Wait()
}

// После остановки диспетчер должен отвергнуть и запоздалый вызов без
// метки входа, даже если на него не распространялись правила сеанса.
func TestServiceAdmissionRetiredDispatcher(t *testing.T) {
	d := &trackingDispatcher{}
	d.admission.scope = "tun"
	d.admission.close()
	dest := xnet.TCPDestination(xnet.LocalHostIP, 443)
	for _, ctx := range []context.Context{
		context.Background(), serviceContext("tun-in"), serviceContext("dns:remote"),
		session.SetForcedOutboundTagToContext(context.Background(), proxyTag),
	} {
		if !d.admission.blocks(ctx, dest) {
			t.Fatal("закрытый диспетчер разрешил предварительный допуск")
		}
		if link, err := d.Dispatch(ctx, dest); link != nil || !errors.Is(err, errServiceAdmission) {
			t.Fatal("закрытый диспетчер пропустил соединение")
		}
		if err := d.DispatchLink(ctx, dest, servicePipe()); !errors.Is(err, errServiceAdmission) {
			t.Fatal("закрытый диспетчер принял канал")
		}
	}
	if err := d.admission.replace([]byte("v1\t0\t1\ttun")); !errors.Is(err, errServicePolicy) {
		t.Fatal("закрытому диспетчеру установлены правила")
	}
}
