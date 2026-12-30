//go:build linux

package bridge

import (
	"bytes"
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport/internet/tls"
	"google.golang.org/protobuf/proto"
)

// Нестандартный ALPN допустим у VMess. Настройки проверки сертификата
// и настройки самого протокола должны остаться в исходном виде.
func TestVMessTLSSession(t *testing.T) {
	config, err := serial.DecodeJSONConfig(bytes.NewReader(readNetworkFixture(t, "vmess-tls-session.json")))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	handler := cfg.Outbound[0]
	before := proto.Clone(handler.ProxySettings)
	if err := beginTransportSession(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := retireTransportSession(); err != nil {
			t.Error(err)
		}
	})
	raw, err := handler.SenderSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	stream := raw.(*proxyman.SenderConfig).StreamSettings
	if stream.GetEffectiveProtocol() != managedVMessTLS || activeTransport.Load() == nil ||
		!proto.Equal(before, handler.ProxySettings) || validConnectALPN(stream) {
		t.Fatal("неверная привязка VMess к транспорту TLS")
	}
	security, err := stream.GetEffectiveSecuritySettings()
	if err != nil {
		t.Fatal(err)
	}
	tc := security.(*tls.Config)
	if tc.ServerName != "untrusted.example.test" || len(tc.NextProtocol) != 1 || tc.NextProtocol[0] != "test-vmess" {
		t.Fatal("изменены параметры TLS для VMess")
	}
}
