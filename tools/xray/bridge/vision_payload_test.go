//go:build linux

package bridge

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// REALITY's TLS target is local too. No public host, account or long-lived key.
func TestVisionProxyPayload(t *testing.T) {
	setup(t)
	armSockets(nil)
	t.Cleanup(disarmSockets)
	const name = "vision.example.test"
	const id = "00000000-0000-4000-8000-000000000022"
	cert, key := loopbackTLSCertificate(t, name)
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	target := httptest.NewUnstartedServer(http.NotFoundHandler())
	target.Config.ErrorLog = log.New(io.Discard, "", 0)
	target.EnableHTTP2 = true
	target.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}
	target.StartTLS()
	t.Cleanup(target.Close)
	secret, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public := base64.RawURLEncoding.EncodeToString(secret.PublicKey().Bytes())
	const shortID = "0123456789abcdef"
	for _, security := range []string{"tls", "reality"} {
		t.Run(security, func(t *testing.T) {
			port := freeTCPPort(t)
			server := fmt.Sprintf(`"security":"tls","tlsSettings":{"certificates":[{"certificateFile":%q,"keyFile":%q,"oneTimeLoading":true}]}`, cert, key)
			if security == "reality" {
				server = fmt.Sprintf(`"security":"reality","realitySettings":{"target":%q,"serverNames":[%q],"privateKey":%q,"shortIds":[%q]}`, target.Listener.Addr().String(), name, base64.RawURLEncoding.EncodeToString(secret.Bytes()), shortID)
			}
			// REALITY may wait five seconds for its initial TLS target probe.
			check := startPayloadServerFor(t, fmt.Sprintf(`{"listen":"127.0.0.1","port":%d,"protocol":"vless",
            "settings":{"decryption":"none","clients":[{"id":%q,"flow":"xtls-rprx-vision"}]},
            "streamSettings":{"network":"raw",%s}}`, port, id, server), dualStackTCPUDP, 8*time.Second)
			for _, tc := range []struct {
				label, uuid, sid string
				protect, ok      bool
			}{
				{"valid", id, shortID, true, true},
				{"protection-refused", id, shortID, false, false},
				{"wrong-uuid", "00000000-0000-4000-8000-000000000033", shortID, true, false},
				{"wrong-short-id", id, "0123456789abcdee", true, false},
			} {
				if security != "reality" && tc.sid != shortID {
					continue
				}
				t.Run(tc.label, func(t *testing.T) {
					client := fmt.Sprintf(`"security":"tls","tlsSettings":{"serverName":%q,"certificates":[{"usage":"verify","certificateFile":%q}]}`, name, cert)
					if security == "reality" {
						client = fmt.Sprintf(`"security":"reality","realitySettings":{"serverName":%q,"password":%q,"shortId":%q,"fingerprint":"chrome"}`, name, public, tc.sid)
					}
					check(t, []byte(fmt.Sprintf(`{"log":{"loglevel":"none"},"stats":{},
                "policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
                "outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"127.0.0.1","port":%d,"id":%q,"encryption":"none","flow":"xtls-rprx-vision"},
                "streamSettings":{"network":"raw",%s}}]}`, port, tc.uuid, client)), tc.protect, tc.ok)
				})
			}
		})
	}
}
