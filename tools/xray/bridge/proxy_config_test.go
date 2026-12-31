//go:build linux

package bridge

import (
	"strings"
	"testing"

	"github.com/xtls/xray-core/infra/conf/serial"
)

func TestDPpassProxyConfig(t *testing.T) {
	config := hysteriaTestConfig(upstreamHysteriaProtocol, "127.0.0.1", "443", hysteriaTestAuth, hysteriaTestName)
	jc, err := serial.DecodeJSONConfig(strings.NewReader(config))
	if err != nil {
		t.Fatal(err)
	}
	settings, err := prepareProxySettings(jc)
	if err != nil || settings == nil {
		t.Fatal("не удалось подготовить Hysteria 2")
	}
	cfg, err := buildProxyConfig(jc, settings)
	if err != nil || len(cfg.Outbound) != 1 || cfg.Outbound[0].Tag != proxyTag || cfg.Outbound[0].ProxySettings != settings {
		t.Fatal("не удалось установить исходящий proxy")
	}

	const block = `{"protocol":"blackhole","tag":"proxy"}`
	for label, outbounds := range map[string]string{
		"missing":   `{"protocol":"blackhole","tag":"block"}`,
		"duplicate": block + "," + block,
		"direct":    `{"protocol":"freedom","tag":"proxy"}`,
		"reply":     `{"protocol":"blackhole","tag":"proxy","settings":{"response":{"type":"http"}}}`,
	} {
		t.Run(label, func(t *testing.T) {
			jc, err := serial.DecodeJSONConfig(strings.NewReader(`{"outbounds":[` + outbounds + `]}`))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := jc.Build(); err != nil {
				t.Fatal(err)
			}
			if _, err := buildProxyConfig(jc, settings); err == nil {
				t.Error("разрешена замена без единственной пустой заглушки")
			}
		})
	}

	socks := string(socks4BridgeConfig(1080, true))
	for label, invalid := range map[string]string{
		"two-custom":      strings.Replace(config, `"outbounds":[`, `"outbounds":[{"protocol":"dppass:socks4","tag":"proxy","settings":{"address":"127.0.0.1","port":1080,"remote_dns":true}},`, 1),
		"duplicate-proxy": strings.Replace(config, `"outbounds":[`, `"outbounds":[`+block+`,`, 1),
		"socks-mux":       strings.Replace(socks, `"tag":"proxy"`, `"tag":"proxy","mux":{"enabled":true}`, 1),
		"socks-stream":    strings.Replace(socks, `"tag":"proxy"`, `"tag":"proxy","streamSettings":{}`, 1),
		"mux":             strings.Replace(config, `"tag":"proxy"`, `"tag":"proxy","mux":{"enabled":true}`, 1),
		"stream":          strings.Replace(config, `"tag":"proxy"`, `"tag":"proxy","streamSettings":{}`, 1),
		"unknown":         strings.Replace(config, `"auth":`, `"insecure":true,"auth":`, 1),
		"auth":            strings.Replace(config, hysteriaTestAuth, `synthetic\r`, 1),
		"tag":             strings.Replace(config, `"tag":"proxy"`, `"tag":"direct"`, 1),
	} {
		t.Run(label, func(t *testing.T) {
			jc, err := serial.DecodeJSONConfig(strings.NewReader(invalid))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := prepareProxySettings(jc); err == nil || strings.Contains(err.Error(), "synthetic") {
				t.Error("ожидался отказ без вывода пароля")
			}
		})
	}
}
