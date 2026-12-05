//go:build linux || windows

package bridge

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
)

const maxServiceProbeBytes = 16 * 1024
const maxServiceProbeTime = 10 * time.Second

type serviceProbeContextKey struct{}

// Protected by the bridge lifecycle mutex. Never reuse a generation.
var serviceProbeGeneration int64
var serviceProbeExhausted bool
var serviceProbeBusy bool
var serviceProbeCancel context.CancelFunc

func advanceServiceProbeGeneration() {
	if serviceProbeGeneration == math.MaxInt64 {
		serviceProbeExhausted = true
		return
	}
	serviceProbeGeneration++
}

func serviceProbeCore() (*core.Instance, bool) {
	if current == nil || companion != nil || serviceProbeExhausted {
		return nil, false
	}
	d, ok := current.GetFeature(routing.DispatcherType()).(*trackingDispatcher)
	if !ok || d.admission.scope != "local" {
		return nil, false
	}
	return current, true
}

// ServiceProbeToken identifies an ordinary local-proxy instance, not a
// credential. TUN has IP-only admission; a domain probe cannot safely
// emulate that ingress, so it is deliberately unavailable.
func ServiceProbeToken() int64 {
	mu.Lock()
	defer mu.Unlock()
	if _, ok := serviceProbeCore(); !ok {
		return 0
	}
	return serviceProbeGeneration
}

// ServiceProbeResult contains only verified timings and total application
// stream bytes (TLS records in both directions). Transport framing, DNS and
// proxy protocol overhead are outside this ceiling. No raw error or host.
type ServiceProbeResult struct {
	Verified bool
	Elapsed time.Duration
	Bytes int
}

type serviceProbeDial func(context.Context) (net.Conn, func() bool, error)

// ProbeServiceHTTPS performs a single explicit HTTPS HEAD / on port 443.
// Normal routing and admission are used: no forced outbound tag, no
// redirects, no retry. A non-proxy route is never recorded as server
// evidence. Only a verified proxy response is returned as success.
func ProbeServiceHTTPS(token int64, host string, maxBytes int, timeout time.Duration) ServiceProbeResult {
	if token <= 0 || !validServiceDomain(host) || !strings.Contains(host, ".") ||
		maxBytes < 1 || maxBytes > maxServiceProbeBytes || timeout <= 0 || timeout > maxServiceProbeTime {
		return ServiceProbeResult{}
	}
	mu.Lock()
	inst, ok := serviceProbeCore()
	if !ok || token != serviceProbeGeneration || serviceProbeBusy {
		mu.Unlock()
		return ServiceProbeResult{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	serviceProbeBusy = true
	serviceProbeCancel = cancel
	mu.Unlock()
	defer func() {
		cancel()
		mu.Lock()
		serviceProbeBusy = false
		serviceProbeCancel = nil
		mu.Unlock()
	}()
	dest := xnet.TCPDestination(xnet.DomainAddress(host), 443)
	result := serviceProbeHTTPS(ctx, host, maxBytes, probeRoots, func(ctx context.Context) (net.Conn, func() bool, error) {
		// The same admission gate as a genuine local proxy flow, while
		// excluding the synthetic measurement from passive learning.
		ob := &session.Outbound{}
		ctx = context.WithValue(ctx, serviceProbeContextKey{}, true)
		ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: localTag})
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{ob})
		conn, err := core.Dial(ctx, inst, dest)
		// Read ob.Tag only after TLS response bytes establish the same
		// happens-before edge used by the existing connection tracker.
		return conn, func() bool { return ob.Tag == proxyTag }, err
	})
	mu.Lock()
	same := current == inst && serviceProbeGeneration == token && companion == nil
	mu.Unlock()
	if !same || ctx.Err() != nil {
		result.Verified = false
	}
	return result
}

// Bound both directions at the actual virtual connection, before I/O.
// TLS cannot bypass this by reading ahead or writing a larger record.
type serviceProbeConn struct {
	net.Conn
	mu sync.Mutex
	remaining int
	used int
}

var errServiceProbeBudget = errors.New("service probe: stream budget exhausted")

func (c *serviceProbeConn) reserve(n int) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if n > c.remaining {
		n = c.remaining
	}
	c.remaining -= n
	return n
}
func (c *serviceProbeConn) settle(reserved, actual int) {
	c.mu.Lock()
	c.remaining += reserved - actual
	c.used += actual
	c.mu.Unlock()
}
func (c *serviceProbeConn) Read(p []byte) (int, error) {
	if len(p) == 0 { return 0, nil }
	limit := c.reserve(len(p))
	if limit == 0 { return 0, errServiceProbeBudget }
	n, err := c.Conn.Read(p[:limit])
	c.settle(limit, n)
	return n, err
}
func (c *serviceProbeConn) Write(p []byte) (int, error) {
	if len(p) == 0 { return 0, nil }
	limit := c.reserve(len(p))
	if limit != len(p) {
		c.settle(limit, 0)
		return 0, errServiceProbeBudget
	}
	n, err := c.Conn.Write(p)
	c.settle(limit, n)
	return n, err
}
func (c *serviceProbeConn) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.used
}

func serviceProbeHTTPS(ctx context.Context, host string, budget int, roots *x509.CertPool, dial serviceProbeDial) (result ServiceProbeResult) {
	start := time.Now()
	raw, route, err := dial(ctx)
	if err != nil || raw == nil { return result }
	defer raw.Close()
	conn := &serviceProbeConn{Conn: raw, remaining: budget}
	defer func() {
		result.Bytes = conn.count()
		result.Elapsed = time.Since(start)
	}()
	stop := context.AfterFunc(ctx, func(){ _ = raw.Close() })
	defer stop()
	tc := tls.Client(conn, &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	if err := tc.HandshakeContext(ctx); err != nil || ctx.Err() != nil || route == nil || !route() {
		return result
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+host+"/", nil)
	if err != nil { return result }
	req.Close = true
	if err := req.Write(tc); err != nil { return result }
	resp, err := http.ReadResponse(bufio.NewReader(tc), req)
	if err != nil { return result }
	defer resp.Body.Close()
	// No following redirects; no user data, cookies, or response body.
	if resp.StatusCode >= 200 && resp.StatusCode < 300 && ctx.Err() == nil && conn.count() > 0 {
		result.Verified = true
	}
	return result
}
