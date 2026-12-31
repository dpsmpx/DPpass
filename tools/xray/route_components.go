package main

import (
	"errors"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
)

// Единственное место, где проверка маршрутов зависит от способа доступа
// к компонентам экземпляра. У Xray 26.11.9 они доступны через GetFeature.
func routeComponents(instance *core.Instance) (routing.Router, outbound.Manager, error) {
	router, ok := instance.GetFeature(routing.RouterType()).(routing.Router)
	if !ok {
		return nil, nil, errors.New("в конфигурации нет маршрутизатора")
	}
	outbounds, ok := instance.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !ok {
		return nil, nil, errors.New("в конфигурации нет исходящих")
	}
	return router, outbounds, nil
}
