// Standalone host-only laboratory test: go test -v collective_peer_tls_test.go.
// Ephemeral identities, loopback only; not a production protocol.
package collectivepeer_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

const protocol = "dppass-collective-lab/1"
const maxFrame = 2053
const timeout = 2 * time.Second

var errSize = errors.New("invalid frame size")

type identity struct {
	cert tls.Certificate
	leaf *x509.Certificate
}

func newIdentity(t *testing.T, name string, now time.Time, expired bool) identity {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: serial.Add(serial, big.NewInt(1)), DNSNames: []string{name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
	if expired {
		cert.NotAfter = now.Add(-time.Minute)
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return identity{tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, leaf}
}
func pool(ids ...identity) *x509.CertPool {
	p := x509.NewCertPool()
	for _, id := range ids {
		p.AddCert(id.leaf)
	}
	return p
}
func configs(a, b identity, now time.Time) (*tls.Config, *tls.Config) {
	s := &tls.Config{Certificates: []tls.Certificate{a.cert}, ClientCAs: pool(b), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{protocol}, SessionTicketsDisabled: true, Time: func() time.Time { return now }}
	c := &tls.Config{Certificates: []tls.Certificate{b.cert}, RootCAs: pool(a), ServerName: a.leaf.DNSNames[0], MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{protocol}, Time: func() time.Time { return now }}
	return s, c
}

// Standard verification first; additionally bind the verified leaf and ALPN to the selected pair.
func checkPeer(c *tls.Conn, expected identity) error {
	if err := c.Handshake(); err != nil {
		return err
	}
	s := c.ConnectionState()
	if s.Version != tls.VersionTLS13 || s.NegotiatedProtocol != protocol || len(s.VerifiedChains) == 0 || len(s.PeerCertificates) != 1 || !bytes.Equal(s.PeerCertificates[0].Raw, expected.leaf.Raw) {
		return errors.New("peer or protocol mismatch")
	}
	return nil
}
func writeFrame(w io.Writer, p []byte) error {
	if len(p) < 1 || len(p) > maxFrame {
		return errSize
	}
	b := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(b, uint16(len(p)))
	copy(b[2:], p)
	n, err := w.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}
func readFrame(r io.Reader) ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(h[:]))
	if n < 1 || n > maxFrame {
		return nil, errSize
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return nil, err
	}
	return p, nil
}

type result struct {
	payload []byte
	err     error
}

// Only one ephemeral IPv4 loopback listener. No discovery, DNS or external network.
func exchange(t *testing.T, s, c *tls.Config, a, b identity, send func(*tls.Conn) error) (result, error) {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err = l.SetDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatal(err)
	}
	out := make(chan result, 1)
	go func() {
		raw, err := l.AcceptTCP()
		if err != nil {
			out <- result{err: err}
			return
		}
		defer raw.Close()
		if err = raw.SetDeadline(time.Now().Add(timeout)); err != nil {
			out <- result{err: err}
			return
		}
		conn := tls.Server(raw, s)
		if err = checkPeer(conn, b); err != nil {
			out <- result{err: err}
			return
		}
		p, err := readFrame(conn)
		out <- result{p, err}
	}()
	raw, err := net.DialTimeout("tcp4", l.Addr().String(), timeout)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if err = raw.SetDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatal(err)
	}
	conn := tls.Client(raw, c)
	err = checkPeer(conn, a)
	if err == nil {
		err = send(conn)
	}
	raw.Close()
	select {
	case got := <-out:
		return got, err
	case <-time.After(2 * timeout):
		t.Fatal("listener did not terminate")
		return result{}, nil
	}
}
func TestVerifiedLoopback(t *testing.T) {
	now := time.Now()
	a, b := newIdentity(t, "a.invalid", now, false), newIdentity(t, "b.invalid", now, false)
	for _, p := range [][]byte{{1}, bytes.Repeat([]byte{0x42}, maxFrame)} {
		s, c := configs(a, b, now)
		got, err := exchange(t, s, c, a, b, func(conn *tls.Conn) error { return writeFrame(conn, p) })
		if err != nil || got.err != nil || !bytes.Equal(got.payload, p) {
			t.Fatalf("valid frame: client=%v server=%v len=%d", err, got.err, len(got.payload))
		}
	}
}
func TestRejectIdentityAndProtocol(t *testing.T) {
	now := time.Now()
	a, b, z := newIdentity(t, "a.invalid", now, false), newIdentity(t, "b.invalid", now, false), newIdentity(t, "z.invalid", now, false)
	expired := newIdentity(t, "a.invalid", now, true)
	for _, tc := range []struct {
		name                   string
		adjust                 func(*tls.Config, *tls.Config)
		wantServer, wantClient identity
	}{
		{"unknown-client", func(s, c *tls.Config) { c.Certificates = []tls.Certificate{z.cert} }, a, b},
		{"missing-client", func(s, c *tls.Config) { c.Certificates = nil }, a, b},
		{"untrusted-server", func(s, c *tls.Config) { c.RootCAs = pool(z) }, a, b},
		{"wrong-server-name", func(s, c *tls.Config) { c.ServerName = "wrong.invalid" }, a, b},
		{"expired-server", func(s, c *tls.Config) { s.Certificates = []tls.Certificate{expired.cert}; c.RootCAs = pool(expired) }, expired, b},
		{"wrong-client-pin", func(s, c *tls.Config) { s.ClientCAs = pool(b, z) }, a, z},
		{"wrong-server-pin", func(s, c *tls.Config) { c.RootCAs = pool(a, z) }, z, b},
		{"missing-alpn", func(s, c *tls.Config) { c.NextProtos = nil }, a, b},
		{"different-alpn", func(s, c *tls.Config) { c.NextProtos = []string{"other/1"} }, a, b},
		{"tls12-only", func(s, c *tls.Config) { c.MinVersion = tls.VersionTLS12; c.MaxVersion = tls.VersionTLS12 }, a, b},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c := configs(a, b, now)
			tc.adjust(s, c)
			got, err := exchange(t, s, c, tc.wantServer, tc.wantClient, func(conn *tls.Conn) error { return writeFrame(conn, []byte{1}) })
			if got.payload != nil || got.err == nil {
				t.Fatalf("server accepted invalid peer: %+v client=%v", got, err)
			}
		})
	}
}
func TestRejectBadFramesOverTLS(t *testing.T) {
	now := time.Now()
	a, b := newIdentity(t, "a.invalid", now, false), newIdentity(t, "b.invalid", now, false)
	for _, tc := range []struct {
		name string
		raw  []byte
		size bool
	}{{"zero", []byte{0, 0}, true}, {"oversize", []byte{0xff, 0xff}, true}, {"truncated-header", []byte{0}, false}, {"truncated-body", []byte{0, 2, 1}, false}} {
		t.Run(tc.name, func(t *testing.T) {
			s, c := configs(a, b, now)
			got, err := exchange(t, s, c, a, b, func(conn *tls.Conn) error { _, err := conn.Write(tc.raw); return err })
			if err != nil || got.payload != nil || got.err == nil || (tc.size && !errors.Is(got.err, errSize)) {
				t.Fatalf("bad frame: client=%v server=%+v", err, got)
			}
		})
	}
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }
func TestFrameWriter(t *testing.T) {
	for _, p := range [][]byte{nil, make([]byte, maxFrame+1)} {
		var b bytes.Buffer
		if !errors.Is(writeFrame(&b, p), errSize) || b.Len() != 0 {
			t.Fatal("invalid length written")
		}
	}
	if !errors.Is(writeFrame(shortWriter{}, []byte{1}), io.ErrShortWrite) {
		t.Fatal("short write ignored")
	}
}
