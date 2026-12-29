package main

import (
	"errors"

	"github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/core"
)

// Адаптер используется только во временном каталоге стенда 26.12.22.
func routeComponents(instance *core.Instance) (*router.Router, *outbound.Manager, error) {
	if instance.Router == nil {
		return nil, nil, errors.New("в конфигурации нет маршрутизатора")
	}
	if instance.Outbound == nil {
		return nil, nil, errors.New("в конфигурации нет исходящих")
	}
	return instance.Router, instance.Outbound, nil
}
