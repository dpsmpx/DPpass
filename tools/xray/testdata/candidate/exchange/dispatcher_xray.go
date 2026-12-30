//go:build linux

package bridge

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
	"github.com/xtls/xray-core/app/dispatcher"
	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/dns/localdns"
	dns "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
)

// В 26.12.22 core.New создаёт DNS и правила до возврата экземпляра.
// Разделяем сборку, чтобы они с самого начала видели обёртки DPpass.
// Стенд принимает конфигурации без слушателей. Вид входа задаётся
// владельцем сеанса и не выбирается из импортированного JSON.
func newCandidateInstance(cfg *core.Config) (*core.Instance, error) {
	return newCandidateSession(context.Background(), cfg, false)
}

func newCandidateSession(ctx context.Context, cfg *core.Config, local bool) (*core.Instance, error) {
	if activeTransport.Load() != nil {
		return nil, errors.New("стенд: транспорт предыдущей сессии ещё занят")
	}
	if len(cfg.Inbound) != 0 || len(cfg.Extension) != 0 {
		return nil, errors.New("стенд: входы и расширения не поддержаны")
	}
	base := new(core.Config)
	var dnsConfig *appdns.Config
	var routes *router.Config
	var dispatch bool
	seen := map[string]bool{}
	for _, msg := range cfg.App {
		if msg == nil || seen[msg.Type] {
			return nil, errors.New("стенд: пустой или повторный компонент")
		}
		seen[msg.Type] = true
		component, err := msg.GetInstance()
		if err != nil {
			return nil, err
		}
		switch v := component.(type) {
		case *dispatcher.Config:
			dispatch = true
		case *appdns.Config:
			dnsConfig = v
		case *router.Config:
			if v.Script != "" {
				return nil, errors.New("стенд: скрипт маршрутизации запрещён")
			}
			// Только статические метки. Иначе при ошибке балансировщика
			// Xray также выберет выход по умолчанию.
			if local {
				for _, rule := range v.Rule {
					if rule.GetBalancingTag() != "" || rule.GetTag() == "" || rule.GetWebhook() != nil {
						return nil, errors.New("стенд: локальному маршруту нужна статическая метка")
					}
				}
			}
			routes = v
		case *log.Config, *policy.Config, *stats.Config, *proxyman.InboundConfig, *proxyman.OutboundConfig:
			base.App = append(base.App, msg)
		default:
			return nil, errors.New("стенд: неизвестный компонент Xray")
		}
	}
	if !dispatch {
		return nil, errors.New("стенд: отсутствует диспетчер")
	}
	// Ядро создаёт только базовые компоненты без обработчиков и правил.
	// До завершения сборки запуск и параллельный доступ к dialer исключены.
	inst, err := core.NewWithContext(ctx, base)
	if err != nil {
		return nil, err
	}
	if err := prepareHTTPSConnect(cfg); err != nil {
		return nil, errors.Join(err, inst.Close())
	}
	if err := beginTransportSession(cfg); err != nil {
		return nil, errors.Join(err, inst.Close())
	}
	if activeTransport.Load() != nil {
		inst.AddComponents(transportLifetime{})
	}
	if err := attachCandidateSession(inst, dnsConfig, routes, cfg.Outbound, local); err != nil {
		return nil, errors.Join(err, inst.Close())
	}
	return inst, nil
}

func attachCandidateSession(inst *core.Instance, cfg *appdns.Config, routes *router.Config, handlers []*core.OutboundHandlerConfig, local bool) error {
	d := &trackingDispatcher{inner: new(dispatcher.DefaultDispatcher), outbounds: inst.Outbound}
	d.admission.scope = "tun"
	if local {
		d.admission.scope = "local"
	}
	if mux, _ := inst.Ctx.Value(workerInstanceKey{}).(*workerproc.ParentMux); mux != nil {
		if local {
			return errWorkerInstance
		}
		d.workerUDP = newWorkerUDPRouter(inst.Ctx, mux.Done())
		context.AfterFunc(d.workerUDP.ctx, d.admission.close)
	}
	inst.Dispatcher = d
	inst.AddComponents(d)
	resolver, err := newCandidateDNS(inst.Ctx, cfg, d)
	if err != nil {
		return err
	}
	d.resolver = resolver
	inst.DNS = resolver
	inst.AddComponents(resolver)
	if routes != nil {
		if err := inst.Router.Init(inst.Ctx, routes, resolver, inst.Outbound, inst.Observatory); err != nil {
			return err
		}
	}
	d.inner.Init(&sessionOutbounds{Manager: inst.Outbound, dispatcher: d}, inst.Router, inst.Policy, inst.Stats, inst.FakeDNS)
	internet.InitSystemDialer(resolver, inst.Outbound)
	for _, h := range handlers {
		if err := core.AddOutboundHandler(inst, h); err != nil {
			return err
		}
	}
	return nil
}

type trackingDispatcher struct {
	workerUDP     *workerUDPRouter
	serviceRoutes serviceRouteBook
	handlers      sessionActivity
	admission     serviceAdmission
	resolver      *sessionDNS
	inner         *dispatcher.DefaultDispatcher
	outbounds     outbound.Manager
}

func (d *trackingDispatcher) Start() error { return d.inner.Start() }

func (d *trackingDispatcher) Close() error {
	drained := d.handlers.stop()
	if d.workerUDP != nil {
		d.workerUDP.cancel()
	}
	d.admission.close()
	d.serviceRoutes.clear()
	err := d.inner.Close()
	select {
	case <-drained:
		return err
	case <-time.After(2 * time.Second):
		return errors.Join(err, errors.New("стенд: завершение исходящих потоков не подтверждено"))
	}
}

func (d *trackingDispatcher) DispatchLink(ctx context.Context, dest xnet.Destination, link *proxyLink) error {
	if d.workerUDP != nil {
		if d.workerUDP.ctx.Err() != nil || !d.handlers.begin() {
			interruptWorkerUDP(link)
			return errWorkerInstance
		}
		defer d.handlers.end()
		if in := session.InboundFromContext(ctx); in != nil && in.Tag == "tun-in" && dest.Network == xnet.Network_UDP {
			return d.dispatchWorkerUDP(ctx, dest, link)
		}
	}
	return d.dispatchLink(d.routeContext(ctx), dest, link)
}

type resolverClient interface {
	dns.Client
	common.Runnable
}

func newCandidateDNS(parent context.Context, cfg *appdns.Config, d *trackingDispatcher) (*sessionDNS, error) {
	ctx, cancel := context.WithCancel(parent)
	s := &sessionDNS{lifetime: ctx, cancel: cancel}
	if cfg == nil {
		s.resolverClient = localdns.New()
		return s, nil
	}
	system, managed := managedDNSChoice(cfg)
	if !managed {
		cancel()
		return nil, errors.New("стенд: политика DNS вне проверенного режима")
	}
	client, err := appdns.New(ctx, cfg, d, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	s.resolverClient = client
	if client.MayUseSystemResolver() != system {
		return nil, errors.Join(errors.New("стенд: неверный выбор системного DNS"), s.Close())
	}
	return s, nil
}

// Запрос живёт до отмены вызывающего или отзыва резолвера.
// В том числе когда клиент localhost не хранит контекст экземпляра.
func (s *sessionDNS) LookupIP(ctx context.Context, domain string, opt dns.IPOption) ([]net.IP, uint32, error) {
	return s.lookup(func() ([]net.IP, uint32, error) {
		if ctx == nil {
			ctx = s.lifetime
		}
		if s.lifetime.Err() != nil {
			return nil, 0, net.ErrClosed
		}
		query, cancel := context.WithCancel(ctx)
		defer cancel()
		unwatch := context.AfterFunc(s.lifetime, cancel)
		defer unwatch()
		ips, ttl, err := s.resolverClient.LookupIP(query, domain, opt)
		if s.lifetime.Err() != nil {
			return nil, 0, net.ErrClosed
		}
		return ips, ttl, err
	})
}

// Dispatch возвращает канал раньше, чем завершается обработчик. При
// отзыве UDP-канала DNS сокет freedom закрывается в конце Dispatch
// исходящего обработчика. Дожидаемся именно этого момента.
type sessionOutbounds struct {
	outbound.Manager
	dispatcher *trackingDispatcher
}

func (m *sessionOutbounds) GetHandler(tag string) outbound.Handler {
	return m.wrap(m.Manager.GetHandler(tag))
}

func (m *sessionOutbounds) GetDefaultHandler() outbound.Handler {
	return m.wrap(m.Manager.GetDefaultHandler())
}

func (m *sessionOutbounds) wrap(handler outbound.Handler) outbound.Handler {
	if handler == nil {
		return nil
	}
	return &sessionHandler{Handler: handler, dispatcher: m.dispatcher}
}

type sessionHandler struct {
	outbound.Handler
	dispatcher *trackingDispatcher
}

func (h *sessionHandler) Dispatch(ctx context.Context, link *proxyLink) {
	d := h.dispatcher
	if (d.workerUDP != nil && d.workerUDP.ctx.Err() != nil) || !d.handlers.begin() {
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		return
	}
	defer d.handlers.end()
	d.selectHandler(ctx, h.Handler).Dispatch(ctx, link)
}
