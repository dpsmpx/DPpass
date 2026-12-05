//go:build linux

package bridge

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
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
