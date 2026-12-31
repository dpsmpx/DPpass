//go:build linux || windows

package bridge

import (
	"context"
	"errors"

	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns/localdns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy"
	xhttp "github.com/xtls/xray-core/proxy/http"
	"github.com/xtls/xray-core/proxy/socks"
)

func init() {
	// Дополнительная оболочка serial.TypedMessage появляется только после
	// проверки политики. Внутри остаются настройки штатных обработчиков.
	common.Must(common.RegisterConfig((*serial.TypedMessage)(nil), func(ctx context.Context, raw interface{}) (interface{}, error) {
		msg, err := raw.(*serial.TypedMessage).GetInstance()
		if err != nil {
			return nil, err
		}
		switch cfg := msg.(type) {
		case *xhttp.ClientConfig:
			return newHTTPSConnect(ctx, cfg)
		case *socks.ServerConfig:
			return newLocalProxy(ctx, cfg)
		case *appdns.Config:
			return newSessionDNS(ctx, cfg)
		case *appdns.NameServer:
			return &sessionDNS{resolverClient: localdns.New()}, nil
		default:
			return nil, errors.New("мост: неизвестная конфигурация сессии")
		}
	}))
}

// В 26.11.9 proxyman не передаёт ошибку Close исходящего обработчика.
// Ждём подтверждения здесь, чтобы при таймауте Stop вернул KindCleanup.
// При Stop отзываем все выходы до ожидания первого из них. Новый запуск
// невозможен, пока запросы, в том числе выполняющие dial, не завершены.
func retireProxyFlows(inst *core.Instance) error {
	manager, ok := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !ok {
		return nil
	}
	var pending []pendingProxy
	for _, handler := range manager.ListHandlers(context.Background()) {
		if h, ok := handler.(proxy.GetOutbound); ok {
			switch c := h.GetOutbound().(type) {
			case *httpsConnect:
				_ = c.Close()
				pending = append(pending, pendingProxy{"HTTPS CONNECT", c.drained})
			case *socks4Outbound:
				_ = c.Close()
				pending = append(pending, pendingProxy{"SOCKS4", c.drained})
			}
		}
	}
	return waitPendingProxies(pending)
}
