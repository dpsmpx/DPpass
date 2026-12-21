//go:build linux

package bridge

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
)

const h3PayloadName = "payload.h3.test"

type h3PayloadTarget struct {
	addr             *net.UDPAddr
	roots            *x509.CertPool
	upload, download []byte
	hits             atomic.Int32
}

// The listener is UDP only. Require HTTP/3 and the expected payload at
// both ends of a real QUIC connection, independently of the outer TLS.
func newH3PayloadTarget(t *testing.T, host net.IP) *h3PayloadTarget {
	t.Helper()
	if !host.IsLoopback() {
		t.Fatal("expected a loopback HTTP/3 server")
	}
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: host})
	if err != nil {
		t.Fatal(err)
	}
	return serveH3Payload(t, socket)
}

func serveH3Payload(t *testing.T, socket net.PacketConn) *h3PayloadTarget {
	t.Helper()
	t.Cleanup(func() { _ = socket.Close() })
	certFile, keyFile := loopbackTLSCertificate(t, h3PayloadName)
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	target := &h3PayloadTarget{
		addr:     socket.LocalAddr().(*net.UDPAddr),
		roots:    x509.NewCertPool(),
		upload:   bytes.Repeat([]byte{0x41, 0, 0x33, 0x7f}, 8192),
		download: bytes.Repeat([]byte{0x75, 0x14, 0xff, 0x08}, 16384),
	}
	target.roots.AddCert(leaf)
	srv := &http3.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{http3.NextProtoH3}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			target.hits.Add(1)
			body, err := io.ReadAll(io.LimitReader(r.Body, int64(len(target.upload)+1)))
			if err != nil || r.Method != http.MethodPost || r.Host != h3PayloadName || r.URL.Path != "/payload" ||
				r.ProtoMajor != 3 || r.TLS == nil || r.TLS.NegotiatedProtocol != http3.NextProtoH3 ||
				!bytes.Equal(body, target.upload) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write(target.download)
		}),
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(socket) }()
	t.Cleanup(func() {
		_ = srv.Close()
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("HTTP/3 listener did not stop")
		}
	})
	return target
}

func (target *h3PayloadTarget) destination() xnet.Destination {
	return xnet.UDPDestination(xnet.IPAddress(target.addr.IP), xnet.Port(target.addr.Port))
}

// The QUIC client knows only the local adapter. Its connected UDP socket
// feeds individual packets to the same tagged link used by the TUN input.
// The adapter has no socket to the target, no DNS and no TCP fallback.
func (target *h3PayloadTarget) check(t *testing.T, d routing.Dispatcher, dest xnet.Destination) {
	t.Helper()
	local := net.IPv6loopback
	if dest.Address.Family().IsIPv4() {
		local = net.IPv4(127, 0, 0, 1)
	}
	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: local})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	adapter, err := net.DialUDP("udp", nil, client.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(serviceContext("tun-in"), 6*time.Second)
	link := &transport.Link{Reader: buf.NewPacketReader(adapter), Writer: buf.NewWriter(adapter)}
	done := make(chan error, 1)
	go func() { done <- d.DispatchLink(ctx, dest, link) }()
	defer func() {
		cancel()
		_ = adapter.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("HTTP/3 UDP dispatch did not stop")
		}
	}()
	before := target.hits.Load()
	conn, err := quic.Dial(ctx, client, adapter.LocalAddr(), &tls.Config{
		RootCAs: target.roots, ServerName: h3PayloadName,
		MinVersion: tls.VersionTLS13, NextProtos: []string{http3.NextProtoH3},
	}, &quic.Config{})
	if err != nil {
		t.Fatalf("QUIC via %v: %v", dest, err)
	}
	defer conn.CloseWithError(0, "test finished")
	state := conn.ConnectionState().TLS
	if state.NegotiatedProtocol != http3.NextProtoH3 || len(state.VerifiedChains) == 0 {
		t.Fatal("missing verified HTTP/3 session")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+h3PayloadName+"/payload", bytes.NewReader(target.upload))
	if err != nil {
		t.Fatal(err)
	}
	tr := &http3.Transport{}
	resp, err := tr.NewClientConn(conn).RoundTrip(req)
	if err != nil {
		t.Fatalf("HTTP/3 via %v: %v", dest, err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(target.download)+1)))
	if err != nil || resp.StatusCode != http.StatusOK || resp.ProtoMajor != 3 ||
		!bytes.Equal(got, target.download) || target.hits.Load() != before+1 {
		t.Fatalf("HTTP/3 via %v: HTTP %d, received %d bytes, deliveries %d: %v", dest, resp.StatusCode, len(got), target.hits.Load()-before, err)
	}
	t.Logf("HTTP/3 via %v: %d bytes up, %d down", dest, len(target.upload), len(got))
}
