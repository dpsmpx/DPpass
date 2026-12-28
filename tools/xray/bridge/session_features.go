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
	"github.com/xtls/xray-core/features/routing"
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
			return &sessionDNS{Client: localdns.New(), drained: make(chan struct{})}, nil
		default:
			return nil, errors.New("мост: неизвестная конфигурация сессии")
		}
	}))
}

// Входы у штатного Xray закрываются последними. Завершить резолвер
// и локальный вход до разрыва транспортов и каналов диспетчера.
func retireCoreSessions(inst *core.Instance) (<-chan struct{}, error) {
	var pendingDNS <-chan struct{}
	var err error
	if inst != nil {
		err = retireHTTPSConnect(inst)
		if d, ok := inst.GetFeature(routing.DispatcherType()).(*trackingDispatcher); ok {
			if d.resolver != nil {
				dnsErr := d.resolver.retire()
				err = errors.Join(err, dnsErr)
				if dnsErr != nil && d.resolver.MayUseSystemResolver() {
					pendingDNS = d.resolver.drained
				}
			}
			if d.local != nil {
				err = errors.Join(err, d.local.Close())
			}
		}
	}
	return pendingDNS, errors.Join(err, retireTransportSession())
}
