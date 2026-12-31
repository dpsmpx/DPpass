//go:build linux || windows

package bridge

import (
	"errors"

	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// Счётчики исходящего proxy: TrafficStats DPpass — трафик через сервер (D-25).
const (
	uplinkCounter   = "outbound>>>proxy>>>traffic>>>uplink"
	downlinkCounter = "outbound>>>proxy>>>traffic>>>downlink"
)

// Перед Build проверяем параметры, которые могут потеряться при
// преобразовании в protobuf. Только DPpass создаёт внутренние сообщения.
func prepareProxySettings(config *conf.Config) (*serial.TypedMessage, error) {
	var selected *conf.OutboundDetourConfig
	for i := range config.OutboundConfigs {
		out := &config.OutboundConfigs[i]
		switch out.Protocol {
		case "hysteria":
			if err := checkHysteriaStream(out.StreamSetting); err != nil {
				return nil, err
			}
			continue
		case socks4Protocol, upstreamHysteriaProtocol:
			if selected != nil || out.Tag != proxyTag || out.Settings == nil || out.StreamSetting != nil ||
				out.SendThrough != nil || out.ProxySettings != nil || hasOutboundMux(out) || out.TargetStrategy != "" {
				return nil, errors.New("мост: Hysteria 2 upstream и SOCKS4 доступны только как отдельный исходящий proxy (D-134, D-192)")
			}
			selected = out
		}
	}
	if selected == nil {
		return nil, nil
	}
	for i := range config.OutboundConfigs {
		if out := &config.OutboundConfigs[i]; out != selected && out.Tag == proxyTag {
			return nil, errors.New("мост: повторный тег proxy")
		}
	}
	payload := *selected.Settings
	var settings *serial.TypedMessage
	switch selected.Protocol {
	case upstreamHysteriaProtocol:
		if _, err := decodeUpstreamHysteria(payload); err != nil {
			return nil, err
		}
		settings = serial.ToTypedMessage(wrapperspb.Bytes(payload))
	case socks4Protocol:
		if _, err := decodeSocks4Config(payload); err != nil {
			return nil, err
		}
		settings = serial.ToTypedMessage(wrapperspb.String(string(payload)))
	default:
		return nil, errors.New("мост: неизвестный исходящий proxy")
	}
	selected.Protocol, selected.Settings = "blackhole", nil
	return settings, nil
}

// Для собственных исходящих DPpass построение маршрутов остаётся у
// Xray. Меняем только единственную заглушку, созданную при подготовке
// конфигурации. Не запускаем другой транспорт при расхождении с ядром.
func buildProxyConfig(jc *conf.Config, settings *serial.TypedMessage) (*core.Config, error) {
	cfg, err := jc.Build()
	if err != nil || settings == nil {
		return cfg, err
	}
	// В 26.12.22 blackhole и freedom имеют один protobuf-тип. Проверяем
	// всё содержимое заглушки, включая безусловное правило блокировки.
	block, err := new(conf.BlackholeConfig).Build()
	if err != nil {
		return nil, err
	}
	selected := -1
	for i, out := range cfg.Outbound {
		if out.Tag != proxyTag {
			continue
		}
		if selected != -1 || !proto.Equal(out.ProxySettings, serial.ToTypedMessage(block)) {
			return nil, errors.New("мост: неверная заглушка исходящего proxy")
		}
		selected = i
	}
	if selected == -1 {
		return nil, errors.New("мост: отсутствует исходящий proxy")
	}
	cfg.Outbound[selected].ProxySettings = settings
	return cfg, nil
}
