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
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

// Общие данные для штатного моста и отдельной проверки Xray без моста.
const hysteriaTestName, hysteriaTestAuth = "hysteria.example.test", "тест:synthetic+@/#%-1"

// Сервер отдельно считает запросы после аутентификации. В штатном
// тесте отслеживаются цели DNS, на стенде нового ядра — цели echo.
type hysteriaTestAuthenticator struct {
	accepted, refused  atomic.Int32
	watchTCP, watchUDP string
	tcpHits, udpHits   atomic.Int32
}

func (a *hysteriaTestAuthenticator) Connect(net.Addr, string, uint64)         {}
func (a *hysteriaTestAuthenticator) Disconnect(net.Addr, string, error)       {}
func (a *hysteriaTestAuthenticator) TCPError(net.Addr, string, string, error) {}
func (a *hysteriaTestAuthenticator) UDPError(net.Addr, string, uint32, error) {}
func (a *hysteriaTestAuthenticator) TCPRequest(_ net.Addr, _ string, addr string) {
	if addr == a.watchTCP {
		a.tcpHits.Add(1)
	}
}
func (a *hysteriaTestAuthenticator) UDPRequest(_ net.Addr, _ string, _ uint32, addr string) {
	if addr == a.watchUDP {
		a.udpHits.Add(1)
	}
}

func (a *hysteriaTestAuthenticator) Authenticate(_ net.Addr, auth string, _ uint64) (bool, string) {
	if auth != hysteriaTestAuth {
		a.refused.Add(1)
		return false, ""
	}
	a.accepted.Add(1)
	return true, "test"
}

func loopbackEchoTargets(t *testing.T, loopback string) [2]string {
	t.Helper()
	tcp, err := net.Listen("tcp", loopback)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tcp.Close() })
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	udp, err := net.ListenPacket("udp", loopback)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	go func() {
		var payload [4096]byte
		for {
			n, from, err := udp.ReadFrom(payload[:])
			if err != nil {
				return
			}
			_, _ = udp.WriteTo(payload[:n], from)
		}
	}()
	return [2]string{tcp.Addr().String(), udp.LocalAddr().String()}
}

func hysteriaTestConfig(protocol, host, port, password, name string) string {
	outbound := fmt.Sprintf(`{"tag":"proxy","protocol":%q,"settings":{
		"address":%q,"port":%s,"auth":%q,"server_name":%q
	}}`, protocol, host, port, password, name)
	if protocol == "hysteria" {
		// Только на стенде оба клиента берут корни из SSL_CERT_FILE.
		// По умолчанию Xray 26.11.9 использует собственный набор корней.
		outbound = fmt.Sprintf(`{"tag":"proxy","protocol":"hysteria",
			"settings":{"version":2,"address":%q,"port":%s},
			"streamSettings":{"network":"hysteria","security":"tls",
				"hysteriaSettings":{"version":2,"auth":%q},"tlsSettings":{"serverName":%q,"useSystemCA":true}}
		}`, host, port, password, name)
	}
	return fmt.Sprintf(`{
		"log":{"loglevel":"none"},"stats":{},
		"policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
		"outbounds":[%s]
	}`, outbound)
}

func exchangeCoreEchoSizes(instance *core.Instance, target xnet.Destination, sizes []int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	conn, err := core.Dial(ctx, instance, target)
	if err != nil {
		return err
	}
	closeConn := sync.OnceFunc(func() { _ = conn.Close() })
	defer closeConn()
	stop := context.AfterFunc(ctx, closeConn)
	defer stop()
	for _, size := range sizes {
		msg := bytes.Repeat([]byte{byte(size%251 + 1)}, size)
		if _, err := conn.Write(msg); err != nil {
			return err
		}
		reply := make([]byte, size+1)
		var n int
		if target.Network == xnet.Network_UDP {
			n, err = conn.Read(reply)
		} else {
			n, err = io.ReadFull(conn, reply[:size])
		}
		if err != nil {
			return err
		}
		if !bytes.Equal(msg, reply[:n]) {
			return fmt.Errorf("ответ отличается: %d байт из %d", n, size)
		}
	}
	return nil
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
