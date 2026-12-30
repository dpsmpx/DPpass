//go:build linux || windows

package bridge

import (
	"context"
	"errors"
	"net"

	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/features/dns"
)

type resolverClient = dns.Client

func newSessionDNS(ctx context.Context, cfg *appdns.Config) (dns.Client, error) {
	system, managed := managedDNSChoice(cfg)
	if !managed {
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
	return &sessionDNS{resolverClient: resolver, cancel: cancel}, nil
}

func (s *sessionDNS) LookupIP(domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	return s.lookup(func() ([]net.IP, uint32, error) {
		return s.resolverClient.LookupIP(domain, option)
	})
}
