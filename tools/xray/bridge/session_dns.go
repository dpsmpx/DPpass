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
)

// ClassicNameServer оставляет UDP-канал открытым, а старый localdns.Client
// не принимает отмену контекста Xray. Прекращаем приём LookupIP,
// дожидаемся активных вызовов и только затем прерываем каналы.
type sessionDNS struct {
	resolverClient
	lifetime context.Context // Контекст для API с отменяемым LookupIP.
	flows    serviceAdmission
	cancel   context.CancelFunc
	lookups  sessionActivity
	once     sync.Once
	err      error
}

func (s *sessionDNS) IsOwnLink(ctx context.Context) bool {
	r, ok := s.resolverClient.(*appdns.DNS)
	return ok && r.IsOwnLink(ctx)
}

func (s *sessionDNS) MayUseSystemResolver() bool {
	r, ok := s.resolverClient.(*appdns.DNS)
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

func managedDNSChoice(cfg *appdns.Config) (system, managed bool) {
	// Фоновое обновление и параллельный поиск могут пережить LookupIP.
	// Автопереназначение системного DNS запрещено до установки обёртки.
	if cfg.EnableParallelQuery || cfg.ServeStale || cfg.Script != "" {
		return false, false
	}
	system = len(cfg.NameServer) == 0
	var udp, other bool
	for _, ns := range cfg.NameServer {
		host := ns.GetAddress().GetAddress().GetDomain()
		if ns.GetServeStale() {
			return false, false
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
		return false, false
	}
	return system, true
}

// Не выдаём ответ, если во время поиска началась остановка сеанса.
func (s *sessionDNS) lookup(resolve func() ([]net.IP, uint32, error)) ([]net.IP, uint32, error) {
	if !s.lookups.begin() {
		return nil, 0, net.ErrClosed
	}
	ips, ttl, err := resolve()
	if !s.lookups.end() {
		return nil, 0, net.ErrClosed
	}
	return ips, ttl, err
}

func (s *sessionDNS) retire() error {
	s.once.Do(func() {
		drained := s.lookups.stop()
		if s.cancel != nil {
			s.cancel()
		}
		select {
		case <-drained:
		case <-time.After(2 * time.Second):
			s.err = errors.New("мост: остановка резолвера не подтверждена")
		}
		s.flows.close()
	})
	return s.err
}

func (s *sessionDNS) Close() error {
	return errors.Join(s.retire(), s.resolverClient.Close())
}
