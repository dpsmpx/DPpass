//go:build linux

package bridge

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"sync/atomic"
	"testing"
	"time"
)

func TestServiceProbeHTTPSBudgetAndVerifiedRoute(t *testing.T) {
	var heads atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead || r.URL.Path != "/" || r.URL.RawQuery != "" {
			t.Error("unexpected request")
		}
		heads.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	dial := func(proxy bool) serviceProbeDial {
		return func(ctx context.Context) (net.Conn, func() bool, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
			return c, func() bool { return proxy }, err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ok := serviceProbeHTTPS(ctx, "example.com", maxServiceProbeBytes, roots, dial(true))
	if !ok.Verified || ok.Bytes <= 0 || ok.Bytes > maxServiceProbeBytes || heads.Load() != 1 {
		t.Fatalf("verified HEAD: %+v, requests=%d", ok, heads.Load())
	}
	wrongRoute := serviceProbeHTTPS(ctx, "example.com", maxServiceProbeBytes, roots, dial(false))
	if wrongRoute.Verified || heads.Load() != 1 { t.Fatal("wrong route sent HTTP request or produced evidence") }
	small := serviceProbeHTTPS(ctx, "example.com", 64, roots, dial(true))
	if small.Verified || small.Bytes > 64 || heads.Load() != 1 { t.Fatalf("budget: %+v", small) }
}

func TestServiceProbeRejectsStaleTokenAndLiveFirewall(t *testing.T) {
	setup(t)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	config := cfg(fmt.Sprintf(`{"tag":"dppass:local","listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"password","accounts":[{"user":"test","pass":"test"}],"udp":true}}`, port))
	initial := []byte("v1\t0\t1\tlocal\nf:example.invalid\t-\ttcp\t443")
	if err := StartWithServiceAdmission(config, NoTun, nil, initial); err != nil { t.Fatal(err) }
	token := ServiceProbeToken()
	if token <= 0 { t.Fatal("missing local generation") }
	for _, x := range []ServiceProbeResult{
		ProbeServiceHTTPS(token, "example.invalid", 1024, time.Second),
		ProbeServiceHTTPS(token+1, "example.invalid", 1024, time.Second),
		ProbeServiceHTTPS(token, "https://example.invalid", 1024, time.Second),
		ProbeServiceHTTPS(token, "example.invalid", maxServiceProbeBytes+1, time.Second),
	} {
		if x.Verified || x.Bytes != 0 { t.Fatalf("unexpected I/O or evidence: %+v", x) }
	}
	if err := Stop(); err != nil { t.Fatal(err) }
	if ServiceProbeToken() != 0 { t.Fatal("stopped generation still available") }
	if err := StartWithServiceAdmission(config, NoTun, nil, initial); err != nil { t.Fatal(err) }
	if ServiceProbeToken() == token { t.Fatal("generation reused") }
	if x := ProbeServiceHTTPS(token, "example.invalid", 1024, time.Second); x.Verified || x.Bytes != 0 {
		t.Fatalf("stale generation: %+v", x)
	}
}


func TestServiceCandidateRequiresBaseProxyAndCurrentAdmission(t *testing.T) {
	setup(t)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	config := cfg(fmt.Sprintf(`{"tag":"dppass:local","listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"password","accounts":[{"user":"test","pass":"test"}],"udp":true}}`, port),
		`"routing":{"domainStrategy":"AsIs","rules":[{"type":"field","domain":["full:direct.example"],"outboundTag":"direct"},{"type":"field","domain":["full:block.example"],"outboundTag":"block"}]}`)
	config = []byte(strings.Replace(string(config), `{"tag": "block", "protocol": "blackhole"}`,
		`{"tag": "block", "protocol": "blackhole"}, {"tag":"direct","protocol":"freedom"}, {"tag":"dppass:service-probe:0","protocol":"blackhole"}`, 1))
	if err := StartWithServiceAdmission(config, NoTun, nil, []byte("v1\t0\t1\tlocal\nf:denied.example\t-\ttcp\t443")); err != nil { t.Fatal(err) }
	d, ok := current.GetFeature(routing.DispatcherType()).(*trackingDispatcher)
	if !ok { t.Fatal("missing tracking dispatcher") }
	allowed := func(host, tag string, internal bool) bool {
		dest := xnet.TCPDestination(xnet.DomainAddress(host), 443)
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: localTag})
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: dest, OriginalTarget: dest}})
		if internal { ctx = context.WithValue(ctx, serviceProbeContextKey{}, true) }
		return d.serviceCandidateAllowed(ctx, dest, tag)
	}
	if !allowed("allowed.example", "dppass:service-probe:0", true) { t.Fatal("default proxy route rejected") }
	for _, host := range []string{"direct.example", "block.example", "denied.example"} {
		if allowed(host, "dppass:service-probe:0", true) { t.Fatal("non-proxy or denied route allowed") }
		if result := ProbeServiceCandidateHTTPS(ServiceProbeToken(), host, 0, 1024, time.Second); result.Verified || result.Bytes != 0 {
			t.Fatalf("unexpected candidate I/O: %+v", result)
		}
		if result := ProbeServiceHTTPS(ServiceProbeToken(), host, 1024, time.Second); result.Verified || result.Bytes != 0 {
			t.Fatalf("unexpected incumbent I/O: %+v", result)
		}
	}
	if allowed("allowed.example", "dppass:service-probe:1", true) || allowed("allowed.example", "dppass:service-probe:0", false) {
		t.Fatal("absent or public slot allowed")
	}
	if result := ProbeServiceCandidateHTTPS(ServiceProbeToken(), "allowed.example", 4, 1024, time.Second); result.Verified || result.Bytes != 0 {
		t.Fatalf("invalid slot: %+v", result)
	}
	if !Running() { t.Fatal("probe stopped current core") }
}

// Loopback only: a freedom redirect is the synthetic alternative fixture,
// not a production candidate protocol. Main proxy is blackhole, so only
// the reserved candidate can reach the TLS server; no listener is added.
func TestServiceCandidateMeasuresRealTLSWithoutReplacingCore(t *testing.T) {
	setup(t)
	var heads atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead || r.Host != "example.com" { t.Error("unexpected probe") }
		heads.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	previousRoots := probeRoots
	probeRoots = x509.NewCertPool()
	probeRoots.AddCert(server.Certificate())
	defer func(){ probeRoots = previousRoots }()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	config := cfg(fmt.Sprintf(`{"tag":"dppass:local","listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"password","accounts":[{"user":"test","pass":"test"}],"udp":true}}`, port))
	config = []byte(strings.Replace(string(config), `{"tag": "proxy", "protocol": "freedom"}`, `{"tag": "proxy", "protocol": "blackhole"}`, 1))
	config = []byte(strings.Replace(string(config), `{"tag": "block", "protocol": "blackhole"}`,
		fmt.Sprintf(`{"tag":"block","protocol":"blackhole"},{"tag":"dppass:service-probe:0","protocol":"freedom","settings":{"redirect":%q}}`, server.Listener.Addr().String()), 1))
	if err := Start(config, NoTun, nil); err != nil { t.Fatal(err) }
	token := ServiceProbeToken()
	if token == 0 { t.Fatal("no session token") }
	if got := ProbeServiceCandidateHTTPS(token,"example.com",0,maxServiceProbeBytes,3*time.Second); !got.Verified || got.Bytes <= 0 || got.Bytes > maxServiceProbeBytes {
		t.Fatalf("reserved candidate: %+v", got)
	}
	if heads.Load() != 1 || ServiceProbeToken() != token || !Running() { t.Fatal("wrong request count or core replaced") }
	if got := ProbeServiceHTTPS(token,"example.com",maxServiceProbeBytes,time.Second); got.Verified || heads.Load() != 1 {
		t.Fatalf("primary unexpectedly used candidate: %+v", got)
	}
}
