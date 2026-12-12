//go:build linux

package bridge

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

func TestVisionUDP443RequiresExplicitClientFlow(t *testing.T) {
	armSockets(nil)
	t.Cleanup(disarmSockets)
	echo, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		var buf [1500]byte
		for {
			n, from, err := echo.ReadFrom(buf[:])
			if err != nil {
				return
			}
			_, _ = echo.WriteTo(buf[:n], from)
		}
	}()

	const name = "vision.example.test"
	cert, key := loopbackTLSCertificate(t, name)
	const id = "00000000-0000-4000-8000-000000000011"
	portListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := portListener.Addr().(*net.TCPAddr).Port
	_ = portListener.Close()
	startTestXray(t, fmt.Sprintf(`{
		"log":{"loglevel":"none"},
		"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless",
			"settings":{"decryption":"none","clients":[{"id":%q,"flow":"xtls-rprx-vision"}]},
			"streamSettings":{"network":"raw","security":"tls","tlsSettings":{"certificates":[{"certificateFile":%q,"keyFile":%q,"oneTimeLoading":true}]}}}],
		"outbounds":[{"protocol":"freedom","settings":{"redirect":%q,"finalRules":[{"action":"allow","ip":["127.0.0.1/32"]}]}}]
	}`, port, id, cert, key, echo.LocalAddr().String()))
	for _, tc := range []struct {
		flow string
		want bool
	}{
		{"xtls-rprx-vision", false},
		{"xtls-rprx-vision-udp443", true},
	} {
		t.Run(tc.flow, func(t *testing.T) {
			client := startTestXray(t, fmt.Sprintf(`{
				"log":{"loglevel":"none"},
				"outbounds":[{"protocol":"vless",
					"settings":{"address":"127.0.0.1","port":%d,"id":%q,"encryption":"none","flow":%q},
					"streamSettings":{"network":"raw","security":"tls","tlsSettings":{"serverName":%q,"certificates":[{"usage":"verify","certificateFile":%q}]}}}]
			}`, port, id, tc.flow, name, cert))
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			c, err := core.Dial(ctx, client, xnet.UDPDestination(xnet.LocalHostIP, 443))
			if err != nil {
				t.Fatal(err)
			}
			closeConn := sync.OnceFunc(func() { _ = c.Close() })
			defer closeConn()
			stop := context.AfterFunc(ctx, closeConn)
			defer stop()
			payload := bytes.Repeat([]byte{0x42}, 1200)
			_, err = c.Write(payload)
			got := make([]byte, len(payload)+1)
			var n int
			if err == nil {
				n, err = c.Read(got)
			}
			if tc.want && (err != nil || !bytes.Equal(payload, got[:n])) {
				t.Fatalf("expected UDP/443 echo, got %d bytes: %v", n, err)
			}
			if !tc.want && (err == nil || n != 0) {
				t.Fatalf("ordinary Vision passed UDP/443, got %d bytes: %v", n, err)
			}
		})
	}
}

func loopbackTLSCertificate(t *testing.T, name string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), 0600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}
