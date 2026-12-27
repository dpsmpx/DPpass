//go:build linux || windows

package bridge

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	appdns "github.com/xtls/xray-core/app/dns"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/dns"
)

// ClassicNameServer отправляет запросы через один UDP-канал с контекстом
// Background. Сам DNS.Close у Xray этот канал не закрывает. Сначала
// запрещаем новые LookupIP и отменяем текущие, затем прерываем канал.
// Так getInboundRay успевает завершиться до вызова terminate при Stop.
type sessionDNS struct {
	*appdns.DNS
	flows   serviceAdmission
	cancel  context.CancelFunc
	mu      sync.Mutex
	closed  bool
	pending int
	drained chan struct{}
	once    sync.Once
	err     error
}

func newSessionDNS(ctx context.Context, cfg *appdns.Config) (dns.Client, error) {
	// Область компилятора DPpass. Фоновое обновление и параллельный
	// поиск могут пережить LookupIP. Системный резолвер оставляем исходным:
	// в TUN Xray проверяет конкретный тип *appdns.DNS для защиты от петли.
	udp := false
	for _, ns := range cfg.NameServer {
		host := ns.GetAddress().GetAddress().GetDomain()
		if strings.EqualFold(host, "localhost") || ns.GetServeStale() {
			return appdns.New(ctx, cfg)
		}
		if ns.GetAddress().GetNetwork() == xnet.Network_UDP && !strings.Contains(host, "://") && !strings.EqualFold(host, "fakedns") {
			udp = true
		}
	}
	if !udp || cfg.EnableParallelQuery || cfg.ServeStale {
		return appdns.New(ctx, cfg)
	}
	ctx, cancel := context.WithCancel(ctx)
	resolver, err := appdns.New(ctx, cfg)
	if err != nil {
		cancel()
		return nil, err
	}
	if resolver.MayUseSystemResolver() {
		cancel()
		return nil, errors.New("мост: неожиданный системный резолвер")
	}
	return &sessionDNS{DNS: resolver, cancel: cancel, drained: make(chan struct{})}, nil
}

func (s *sessionDNS) LookupIP(domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, 0, net.ErrClosed
	}
	s.pending++
	s.mu.Unlock()
	ips, ttl, err := s.DNS.LookupIP(domain, option)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending--
	if s.closed {
		if s.pending == 0 {
			close(s.drained)
		}
		return nil, 0, net.ErrClosed
	}
	return ips, ttl, err
}

func (s *sessionDNS) retire() error {
	s.once.Do(func() {
		s.mu.Lock()
		s.closed = true
		pending := s.pending
		s.mu.Unlock()
		s.cancel()
		if pending != 0 {
			select {
			case <-s.drained:
			case <-time.After(2 * time.Second):
				s.err = errors.New("мост: остановка резолвера не подтверждена")
			}
		}
		s.flows.close()
	})
	return s.err
}

func (s *sessionDNS) Close() error {
	return errors.Join(s.retire(), s.DNS.Close())
}
