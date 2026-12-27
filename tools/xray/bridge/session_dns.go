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

// ClassicNameServer оставляет UDP-канал открытым, а localdns.Client
// не принимает отмену контекста Xray. Прекращаем приём LookupIP,
// дожидаемся активных вызовов и только затем прерываем каналы.
type sessionDNS struct {
	dns.Client
	flows   serviceAdmission
	cancel  context.CancelFunc
	mu      sync.Mutex
	closed  bool
	pending int
	drained chan struct{}
	once    sync.Once
	err     error
}

func (s *sessionDNS) IsOwnLink(ctx context.Context) bool {
	r, ok := s.Client.(*appdns.DNS)
	return ok && r.IsOwnLink(ctx)
}

func (s *sessionDNS) MayUseSystemResolver() bool {
	r, ok := s.Client.(*appdns.DNS)
	return !ok || r.MayUseSystemResolver()
}

// XrayDns.compile создаёт отдельную запись на правило и один сервер
// по умолчанию. При смешанной политике нельзя допустить, чтобы отмена
// запроса UDP запустила системный поиск как запасной вариант.
func singleDNSChoice(cfg *appdns.Config) bool {
	if !cfg.DisableFallbackIfMatch || cfg.DisableFallback {
		return false
	}
	for i, ns := range cfg.NameServer {
		rule := i < len(cfg.NameServer)-1
		hasDomains := len(ns.GetDomain()) != 0
		if !ns.GetFinalQuery() || ns.GetSkipFallback() != rule || hasDomains != rule {
			return false
		}
	}
	return true
}

func newSessionDNS(ctx context.Context, cfg *appdns.Config) (dns.Client, error) {
	// Фоновое обновление и параллельный поиск могут пережить LookupIP.
	// Автопереназначение системного DNS запрещено до установки обёртки.
	if cfg.EnableParallelQuery || cfg.ServeStale || cfg.Script != "" {
		return appdns.New(ctx, cfg)
	}
	system := len(cfg.NameServer) == 0
	var udp, other bool
	for _, ns := range cfg.NameServer {
		host := ns.GetAddress().GetAddress().GetDomain()
		if ns.GetServeStale() {
			return appdns.New(ctx, cfg)
		}
		if strings.EqualFold(host, "localhost") {
			system = true
		} else if ns.GetAddress().GetNetwork() == xnet.Network_UDP && !strings.Contains(host, "://") && !strings.EqualFold(host, "fakedns") {
			udp = true
		} else {
			other = true
		}
	}
	// У пустого раздела dns Xray сам добавит localhost. Несколько
	// серверов с системным поиском допускаем только без перебора.
	if (!udp && other) || (system && len(cfg.NameServer) > 1 && !singleDNSChoice(cfg)) {
		return appdns.New(ctx, cfg)
	}
	ctx, cancel := context.WithCancel(ctx)
	resolver, err := appdns.New(ctx, cfg)
	if err != nil {
		cancel()
		return nil, err
	}
	if resolver.MayUseSystemResolver() != system {
		cancel()
		return nil, errors.New("мост: выбор системного резолвера не совпал с конфигурацией")
	}
	return &sessionDNS{Client: resolver, cancel: cancel, drained: make(chan struct{})}, nil
}

func (s *sessionDNS) LookupIP(domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, 0, net.ErrClosed
	}
	s.pending++
	s.mu.Unlock()
	ips, ttl, err := s.Client.LookupIP(domain, option)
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
		if s.cancel != nil {
			s.cancel()
		}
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
	return errors.Join(s.retire(), s.Client.Close())
}
