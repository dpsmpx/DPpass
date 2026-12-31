package bridge

import (
	"context"
	"errors"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
)

// trackingDispatcher — диспетчер ядра с учётом соединений.
type trackingDispatcher struct {
	local         *localProxy
	tunUDP        sessionActivity
	workerUDP     *workerUDPRouter
	admission     serviceAdmission
	resolver      *sessionDNS
	inner         *dispatcher.DefaultDispatcher
	outbounds     outbound.Manager
	router        routing.Router
	serviceRoutes serviceRouteBook
}

func init() {
	// Маркер обёртки — сообщение, у которого в Xray нет своей фабрики.
	common.Must(common.RegisterConfig((*dispatcher.SessionConfig)(nil), func(ctx context.Context, _ interface{}) (interface{}, error) {
		d := &trackingDispatcher{inner: new(dispatcher.DefaultDispatcher)}
		// Те же зависимости, что у фабрики Xray: и порядок готовности тот же.
		if err := core.RequireFeatures(ctx, func(om outbound.Manager, router routing.Router, pm policy.Manager, sm stats.Manager, resolver dns.Client) error {
			d.resolver, _ = resolver.(*sessionDNS)
			d.outbounds = om
			d.router = router
			return d.inner.Init(&dispatcher.Config{}, om, &serviceRouteRouter{Router: router, dispatcher: d}, pm, sm)
		}); err != nil {
			return nil, err
		}
		return d, nil
	}))
}

// Внутренние маркеры ставятся только в проверенной конфигурации.
// JSON не выбирает фабрики диспетчера, локального прокси и DNS.
func withConnTracking(cfg *core.Config) *core.Config {
	for _, in := range cfg.Inbound {
		if in.Tag == localTag && in.ProxySettings.Type == socksType {
			in.ProxySettings = serial.ToTypedMessage(in.ProxySettings)
		}
	}
	hasDNS := false
	for i, app := range cfg.App {
		if app.Type == serial.GetMessageType(&appdns.Config{}) {
			hasDNS = true
			cfg.App[i] = serial.ToTypedMessage(app)
		}
		if app.Type == serial.GetMessageType(&dispatcher.Config{}) {
			cfg.App[i] = serial.ToTypedMessage(&dispatcher.SessionConfig{})
		}
	}
	if !hasDNS {
		// Без раздела dns ядро добавляет localdns.Client. Сохраняем
		// именно этот клиент, помечая его для учёта вызовов сессии.
		cfg.App = append(cfg.App, serial.ToTypedMessage(serial.ToTypedMessage(&appdns.NameServer{})))
	}
	return cfg
}

func (*trackingDispatcher) Type() interface{} { return routing.DispatcherType() }

func (d *trackingDispatcher) Start() error { return d.inner.Start() }

func (d *trackingDispatcher) Close() error {
	drained := d.tunUDP.stop()
	if d.workerUDP != nil {
		d.workerUDP.cancel()
	}
	d.admission.close()
	err := d.inner.Close()
	// Отмена потока лишь будит обработчик. Выходной сокет освобождается
	// при возврате из DispatchLink. До этого запускать новый сеанс нельзя.
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-drained:
		return err
	case <-timer.C:
		return errors.Join(err, errors.New("остановка UDP через TUN не подтверждена"))
	}
}

// DispatchLink — вход TUN и тестовый вход: каналы входа ядро передаёт
// исходящему; чтение — от программы к серверу, запись — ответ.
func (d *trackingDispatcher) DispatchLink(ctx context.Context, dest xnet.Destination, link *transport.Link) error {
	if dest.Network == xnet.Network_UDP {
		if in := session.InboundFromContext(ctx); in != nil && in.Tag == "tun-in" {
			if !d.tunUDP.begin() {
				interruptWorkerUDP(link)
				return errServiceAdmission
			}
			defer d.tunUDP.end()
			if d.workerUDP != nil {
				return d.dispatchWorkerUDP(ctx, dest, link)
			}
		}
	}
	return d.dispatchLink(ctx, dest, link)
}

func (d *trackingDispatcher) Dispatch(ctx context.Context, dest xnet.Destination) (*proxyLink, error) {
	return d.dispatch(ctx, dest)
}
