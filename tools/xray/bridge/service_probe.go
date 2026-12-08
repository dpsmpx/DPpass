//go:build linux || windows

package bridge

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common"
	routingsession "github.com/xtls/xray-core/features/routing/session"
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
	return probeServiceHTTPSVia(token, host, proxyTag, maxBytes, timeout)
}

// ProbeServiceCandidateHTTPS uses only a precompiled reserved slot, and only
// when the identical local destination would ordinarily be sent to proxy.
func ProbeServiceCandidateHTTPS(token int64, host string, slot int, maxBytes int, timeout time.Duration) ServiceProbeResult {
	if slot < 0 || slot >= 4 { return ServiceProbeResult{} }
	return probeServiceHTTPSVia(token, host, "dppass:service-probe:"+string(rune('0'+slot)), maxBytes, timeout)
}

func probeServiceHTTPSVia(token int64, host, tag string, maxBytes int, timeout time.Duration) ServiceProbeResult {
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
		ob := &session.Outbound{Target: dest, OriginalTarget: dest}
		ctx = context.WithValue(ctx, serviceProbeContextKey{}, true)
		ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: localTag})
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{ob})
		// Incumbent and alternatives both require a base proxy decision
		// BEFORE I/O. Automatic probes must not even perform a direct TLS
		// handshake for destinations governed by DIRECT or BLOCK.
		d, ok := inst.GetFeature(routing.DispatcherType()).(*trackingDispatcher)
		if !ok || !d.serviceCandidateAllowed(ctx, dest, tag) || ctx.Err() != nil {
			return nil, nil, errServiceAdmission
		}
		if tag != proxyTag {
			// Only the internal probe context may force this reserved outbound.
			// Dispatch still performs live admission, including revocation.
			ctx = session.SetForcedOutboundTagToContext(ctx, tag)
		}
		conn, err := core.Dial(ctx, inst, dest)
		// Read ob.Tag only after TLS response bytes establish the same
		// happens-before edge used by the existing connection tracker.
		return conn, func() bool { return ob.Tag == tag }, err
	})
	mu.Lock()
	same := current == inst && serviceProbeGeneration == token && companion == nil
	mu.Unlock()
	if !same || ctx.Err() != nil {
		result.Verified = false
	}
	return result
}

// Check the base route before forcing the alternative; rule error is
// not permission to fall back. The normal admission check runs again in
// Dispatch under its own lock, fencing concurrent policy changes.
func (d *trackingDispatcher) serviceCandidateAllowed(ctx context.Context, dest xnet.Destination, tag string) bool {
	if ctx.Value(serviceProbeContextKey{}) == nil || !d.admission.covered(ctx) ||
		d.admission.blocks(ctx, dest) || d.outbounds.GetHandler(tag) == nil || d.router == nil {
		return false
	}
	return d.serviceBaseProxy(ctx)
}

// Only an ordinary proxy decision may be refined; a router error never
// grants permission. Never override an explicit forced outbound.
func (d *trackingDispatcher) serviceBaseProxy(ctx context.Context) bool {
	if d.router == nil || session.GetForcedOutboundTagFromContext(ctx) != "" { return false }
	route, err := d.router.PickRoute(routingsession.AsRoutingContext(ctx))
	if err == nil {
		return route.GetOutboundTag() == proxyTag && d.outbounds.GetHandler(proxyTag) != nil
	}
	if err != common.ErrNoClue { return false }
	handler := d.outbounds.GetDefaultHandler()
	return handler != nil && handler.Tag() == proxyTag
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
