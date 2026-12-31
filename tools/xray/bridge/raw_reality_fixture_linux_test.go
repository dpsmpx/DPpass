//go:build linux

package bridge

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/reality"
)

const realityTestName = "reality.example.test"

// Локальная цель для штатного сервера REALITY. Её временный сертификат
// не входит в доверенные. При несовпадении ключа или short ID клиент
// должен отвергнуть обычный TLS, даже если имя в сертификате верное.
func realityTestTarget(t *testing.T) string {
	t.Helper()
	cert, key := loopbackTLSCertificate(t, realityTestName)
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.Listener.Addr().String()
}

func realityTestKey(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// Одни и те же параметры для проверки транспорта на обоих API и
// сквозной проверки VLESS с отдельным сервером на закреплённом ядре.
type vlessTestSecurity struct {
	server, client, wrongKey, wrongID string
}

func realityTestSecurity(t *testing.T) vlessTestSecurity {
	t.Helper()
	key := realityTestKey(t)
	encode := base64.RawURLEncoding.EncodeToString
	public := encode(key.PublicKey().Bytes())
	const shortID = "0123456789abcdef"
	client := func(password, sid string) string {
		return fmt.Sprintf(`"security":"reality","realitySettings":{
			"serverName":%q,"password":%q,"shortId":%q,"fingerprint":"chrome"}`, realityTestName, password, sid)
	}
	return vlessTestSecurity{
		server: fmt.Sprintf(`"security":"reality","realitySettings":{
			"target":%q,"serverNames":[%q],"privateKey":%q,"shortIds":[%q]}`,
			realityTestTarget(t), realityTestName, encode(key.Bytes()), shortID),
		client:   client(public, shortID),
		wrongKey: client(encode(realityTestKey(t).PublicKey().Bytes()), shortID),
		wrongID:  client(public, "0123456789abcdee"),
	}
}

// Независимый приёмник останавливается после полного ClientHello.
// При разрыве отправляет ошибку, при отмене и Stop ждёт закрытия.
func stalledRealityPeer(t *testing.T, host string, abort bool) (xnet.Destination, <-chan struct{}) {
	t.Helper()
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP(host)})
	if err != nil {
		t.Fatal(err)
	}
	hello, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	t.Cleanup(func() {
		close(release)
		_ = listener.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("приёмник ClientHello не остановлен")
		}
	})
	go func() {
		defer close(done)
		conn, err := listener.AcceptTCP()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
		server := tls.Server(conn, &tls.Config{GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			if info.ServerName == realityTestName {
				close(hello)
				if !abort {
					<-release
				}
			}
			return nil, errors.New("стенд завершил рукопожатие")
		}})
		_ = server.Handshake()
	}()
	return xnet.TCPDestination(xnet.ParseAddress(host), xnet.Port(listener.Addr().(*net.TCPAddr).Port)), hello
}

func testRawRealityHandshakes(t *testing.T, sockets chan syscall.RawConn, start rawStart) {
	security := realityTestSecurity(t)
	stream := fmt.Sprintf(`{"network":"raw",%s}`, security.server)
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP(host)})
			if err != nil {
				t.Fatal(err)
			}
			server := xnet.TCPDestination(xnet.ParseAddress(host), xnet.Port(l.Addr().(*net.TCPAddr).Port))
			_ = l.Close()
			peer := newTransportEcho(t, server, stream)
			var retired rawTLSDial
			for _, flow := range []string{"", "xtls-rprx-vision", "xtls-rprx-vision-udp443"} {
				label := flow
				if label == "" {
					label = "plain"
				}
				for _, mode := range []string{"wrong-key", "wrong-id", "peer-abort", "cancel", "stop", "verified"} {
					t.Run(label+"/"+mode, func(t *testing.T) {
						dial := checkRealityHandshake(t, sockets, start, peer, security, host, flow, mode, retired)
						if mode == "verified" {
							retired = dial
						}
					})
				}
			}
		})
	}
}

// Если новый сеанс уже начат, прежний клиент всё равно не должен
// получить сокет под защитой нового владельца.
func checkRealityHandshake(t *testing.T, sockets chan syscall.RawConn, start rawStart, peer *packetUpPeer,
	security vlessTestSecurity, host, flow, mode string, retired rawTLSDial) rawTLSDial {
	t.Helper()
	dest, settings := peer.dest, security.client
	var hello <-chan struct{}
	switch mode {
	case "wrong-key":
		settings = security.wrongKey
	case "wrong-id":
		settings = security.wrongID
	case "peer-abort", "cancel", "stop":
		dest, hello = stalledRealityPeer(t, host, mode == "peer-abort")
	}
	config := fmt.Sprintf(`{"log":{"loglevel":"none"},"stats":{},
		"policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
		"outbounds":[{"tag":"proxy","protocol":"vless","settings":{
		"address":%q,"port":%d,"id":"00000000-0000-4000-8000-000000000022","encryption":"none","flow":%q},
		"streamSettings":{"network":"raw",%s}}]}`, host, dest.Port, flow, settings)
	dial, stop := start(t, config, dest.NetAddr())

	if mode == "verified" && retired != nil {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		if c, err := retired(ctx, dest); c != nil || err == nil || ctx.Err() != nil || len(sockets) != 0 {
			t.Fatal("старый клиент REALITY получил доступ к новому сеансу")
		}
	}
	if mode == "stop" {
		stopDuringRawTLS(t, dial, dest, hello, stop)
		return nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	if mode == "cancel" {
		go func() {
			select {
			case <-hello:
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	c, err := dial(ctx, dest)
	open := rawSocketOpen(t, sockets)
	if mode == "verified" {
		client, ok := c.(*reality.UConn)
		if err != nil || !ok || !client.Verified || !open() {
			t.Fatalf("нет проверенного соединения REALITY: %T %v", c, err)
		}
		t.Cleanup(func() { _ = c.Close() })
		// В начале сервер REALITY может ждать пять секунд, пока
		// завершится первая проба локальной цели.
		peer.echoWithin(t, c, 0x42, 8*time.Second)
	} else {
		if err == nil || c != nil || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("неожиданный результат REALITY: %T %v", c, err)
		}
		switch mode {
		case "wrong-key", "wrong-id":
			var unknown x509.UnknownAuthorityError
			if !errors.As(err, &unknown) {
				t.Fatalf("ожидался отказ доверия: %v", err)
			}
		case "peer-abort":
			select {
			case <-hello:
			default:
				t.Fatal("разрыв до получения ClientHello")
			}
		case "cancel":
			if !errors.Is(ctx.Err(), context.Canceled) {
				t.Fatal("нет отмены после ClientHello")
			}
		}
		if open() {
			t.Error("после ошибки REALITY сокет открыт")
		}
	}
	stop()
	if open() {
		t.Error("после Stop сокет открыт")
	}
	return dial
}
