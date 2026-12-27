//go:build linux || windows

package bridge

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// В Xray 26.11.9 остановка слушателя не закрывает принятые соединения.
// В частности, UDP ASSOCIATE держит свой порт до закрытия управляющего
// TCP, в том числе до первой датаграммы, когда диспетчер ещё не вызван.
// Владельцем соединений служит сам вход D-95 одного экземпляра ядра.
type localProxy struct {
	*socks.Server
	mu      sync.Mutex
	clients map[*localClient]struct{}
	closed  bool
	drained chan struct{}
	once    sync.Once
	err     error
}

type localClient struct {
	routing.Dispatcher
	owner  *localProxy
	conn   stat.Connection
	cancel context.CancelFunc
	udp    bool
}

func newLocalProxy(ctx context.Context, cfg *socks.ServerConfig) (*localProxy, error) {
	in := session.InboundFromContext(ctx)
	inst := core.FromContext(ctx)
	if in == nil || in.Tag != localTag || inst == nil {
		return nil, errors.New("мост: неверный вход локального прокси")
	}
	d, ok := inst.GetFeature(routing.DispatcherType()).(*trackingDispatcher)
	if !ok || d.local != nil {
		return nil, errors.New("мост: нет свободного диспетчера локального прокси")
	}
	server, err := socks.NewServer(ctx, cfg)
	if err != nil {
		return nil, err
	}
	d.local = &localProxy{Server: server, clients: make(map[*localClient]struct{}), drained: make(chan struct{})}
	return d.local, nil
}

func (p *localProxy) Process(ctx context.Context, network xnet.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return net.ErrClosed
	}
	ctx, cancel := context.WithCancel(ctx)
	client := &localClient{Dispatcher: dispatcher, owner: p, conn: conn, cancel: cancel}
	p.clients[client] = struct{}{}
	p.mu.Unlock()
	defer func() {
		cancel()
		p.mu.Lock()
		delete(p.clients, client)
		if p.closed && len(p.clients) == 0 {
			close(p.drained)
		}
		p.mu.Unlock()
	}()
	return p.Server.Process(ctx, network, conn, client)
}

// Синхронизируем первый UDP-пакет с Close. После открытия канала
// закрываем только управляющий TCP. Сам SOCKS завершит цикл чтения,
// вызовет RemoveRay и лишь затем вернётся из Process. Если прервать
// канал раньше, в Xray 26.11.9 terminate гоняется с getInboundRay.
func (c *localClient) Dispatch(ctx context.Context, dest xnet.Destination) (*transport.Link, error) {
	if dest.Network == xnet.Network_UDP {
		c.owner.mu.Lock()
		if c.owner.closed {
			c.owner.mu.Unlock()
			return nil, net.ErrClosed
		}
		c.udp = true
		c.owner.mu.Unlock()
	}
	return c.Dispatcher.Dispatch(ctx, dest)
}

// В Xray Close вызывают и TCP worker, и обработчик входа. Возвращаем
// один результат обоим. При тайм-ауте Stop попадёт в карантин D-199.
func (p *localProxy) Close() error {
	p.once.Do(func() {
		p.mu.Lock()
		p.closed = true
		clients := make([]*localClient, 0, len(p.clients))
		for client := range p.clients {
			clients = append(clients, client)
		}
		p.mu.Unlock()
		if len(clients) == 0 {
			return
		}
		for _, c := range clients {
			if !c.udp {
				c.cancel()
			}
			if err := c.conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				p.err = errors.Join(p.err, err)
			}
		}
		select {
		case <-p.drained:
		case <-time.After(2 * time.Second):
			p.err = errors.Join(p.err, errors.New("мост: остановка локального прокси не подтверждена"))
		}
	})
	return p.err
}
