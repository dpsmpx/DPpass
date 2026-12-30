//go:build linux

package bridge

import (
	"bytes"
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	xserial "github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/tls"
	"google.golang.org/protobuf/proto"
)

func rawTLSConfig(t *testing.T) *core.Config {
	t.Helper()
	config, err := serial.DecodeJSONConfig(bytes.NewReader(readNetworkFixture(t, "vmess-tls-session.json")))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// Проверяем границы преобразования после Build. Содержимое самой
// маски не интерпретируется и не должно меняться в мосте.
func TestRawTLSSelection(t *testing.T) {
	for _, mode := range []string{"direct", "no-security", "reality", "tcp-mask", "udp-mask"} {
		t.Run(mode, func(t *testing.T) {
			cfg := rawTLSConfig(t)
			handler := cfg.Outbound[0]
			raw, err := handler.SenderSettings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			stream := raw.(*proxyman.SenderConfig).StreamSettings
			switch mode {
			case "direct":
				handler.ProxySettings = xserial.ToTypedMessage(&freedom.Config{})
			case "no-security":
				stream.SecurityType, stream.SecuritySettings = "", nil
			case "reality":
				r := xserial.ToTypedMessage(&reality.Config{})
				stream.SecurityType, stream.SecuritySettings = r.Type, []*xserial.TypedMessage{r}
			case "tcp-mask":
				stream.Tcpmasks = []*xserial.TypedMessage{{Type: "test"}}
			case "udp-mask":
				stream.Udpmasks = []*xserial.TypedMessage{{Type: "test"}}
			}
			handler.SenderSettings = xserial.ToTypedMessage(raw)
			before := proto.Clone(cfg)
			t.Cleanup(func() {
				if err := retireTransportSession(); err != nil {
					t.Error(err)
				}
			})
			if err := beginTransportSession(cfg); err != nil {
				t.Fatal(err)
			}
			if activeTransport.Load() != nil || !proto.Equal(before, cfg) {
				t.Fatal("наблюдатель подменил посторонний транспорт")
			}
		})
	}
}

// Нестандартный ALPN допустим у VMess. Настройки проверки сертификата
// и настройки самого протокола должны остаться в исходном виде.
func TestVMessTLSSession(t *testing.T) {
	cfg := rawTLSConfig(t)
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
	if stream.GetEffectiveProtocol() != managedRawTLS || activeTransport.Load() == nil ||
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
