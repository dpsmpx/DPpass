//go:build linux || windows

package bridge

import (
	"encoding/json"

	"github.com/xtls/xray-core/infra/conf"
)

// D-152. Компилятор рабочего процесса задаёт у proxy только тег и
// протокол. В 26.12.22 Build удаляет streamSettings у blackhole и
// игнорирует старый mux. Проверка одного protobuf здесь недостаточна.
func checkWorkerInput(config *conf.Config) error {
	found := false
	for i := range config.OutboundConfigs {
		out := &config.OutboundConfigs[i]
		if out.Tag != proxyTag {
			continue
		}
		if found || out.Protocol != "blackhole" || out.Settings != nil || out.StreamSetting != nil ||
			out.SendThrough != nil || out.ProxySettings != nil || hasOutboundMux(out) || out.TargetStrategy != "" {
			return fail(KindConfig, "мост: для отдельного процесса требуется пустая заглушка proxy")
		}
		found = true
	}
	if !found {
		return fail(KindConfig, "мост: отсутствует заглушка proxy для отдельного процесса")
	}
	return nil
}

// Build upstream applies environment values before the protobuf policy can
// examine it. Executable configuration must be refused at the input boundary.
func checkConfigInput(config *conf.Config) error {
	if len(config.Env) != 0 || config.Geodata != nil {
		return fail(KindConfig, "мост: настройки среды и загрузка геоданных запрещены (D-132)")
	}
	if (config.DNSConfig != nil && config.DNSConfig.Script != "") ||
		(config.RouterConfig != nil && config.RouterConfig.Script != "") {
		return fail(KindConfig, "мост: исполняемые настройки DNS и маршрутизации запрещены (D-132)")
	}
	checkStream := func(stream *conf.StreamConfig) error {
		if stream == nil {
			return nil
		}
		for _, xhttp := range []*conf.SplitHTTPConfig{stream.XHTTPSettings, stream.SplitHTTPSettings} {
			if err := checkXHTTPInput(xhttp); err != nil {
				return err
			}
		}
		if stream.FinalMask == nil {
			return nil
		}
		if len(stream.FinalMask.Tcp) != 0 {
			return fail(KindConfig, "мост: параметры маски TCP не поддерживаются (D-132)")
		}
		for _, mask := range stream.FinalMask.Udp {
			if mask.Type != "salamander" && mask.Type != "udphop" {
				return fail(KindConfig, "мост: допустимы только маски UDP из IR (D-132)")
			}
		}
		return nil
	}
	for _, inbound := range config.InboundConfigs {
		if err := checkStream(inbound.StreamSetting); err != nil {
			return err
		}
	}
	for _, outbound := range config.OutboundConfigs {
		if err := checkStream(outbound.StreamSetting); err != nil {
			return err
		}
	}
	return nil
}

// Xray 26.11.9 заменяет параметры XHTTP содержимым extra при Build.
// Отдельный транспорт загрузки не входит в IR и не получил бы номер
// сеанса от моста. Нулевое начало непустого диапазона приводит к panic
// в packet-up уже после успешной проверки конфигурации ядром.
func checkXHTTPInput(cfg *conf.SplitHTTPConfig) error {
	if cfg == nil {
		return nil
	}
	if cfg.Extra != nil {
		var extra conf.SplitHTTPConfig
		if err := json.Unmarshal(cfg.Extra, &extra); err != nil {
			return fail(KindConfig, "мост: некорректные параметры extra XHTTP (D-132)")
		}
		cfg = &extra
	}
	if cfg.DownloadSettings != nil {
		return fail(KindConfig, "мост: отдельный транспорт загрузки XHTTP не поддерживается (D-132)")
	}
	size := cfg.ScMaxEachPostBytes
	if size.From < 0 || (size.From == 0 && size.To != 0) {
		return fail(KindConfig, "мост: размер отправки XHTTP должен быть положительным (D-132)")
	}
	return nil
}
