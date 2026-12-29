//go:build linux || windows

package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

const socks4Protocol = "dppass:socks4"

var errSocks4Config = errors.New("мост: неверные настройки SOCKS4 (D-192)")

type socks4Config struct {
	Address   netip.Addr `json:"address"`
	Port      uint16     `json:"port"`
	UserID    string     `json:"user_id"`
	RemoteDNS *bool      `json:"remote_dns"`
}

func decodeSocks4Config(payload []byte) (socks4Config, error) {
	var c socks4Config
	if len(payload) > 4096 {
		return c, errSocks4Config
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&c); err != nil || !c.Address.IsValid() ||
		c.Address.Zone() != "" || c.Address.IsUnspecified() || c.Address.IsMulticast() ||
		c.Port == 0 || c.RemoteDNS == nil {
		return c, errSocks4Config
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return c, errSocks4Config
	}
	request, err := socks4Request("192.0.2.1", 1, c.UserID, *c.RemoteDNS)
	clear(request)
	if err != nil {
		return c, errSocks4Config
	}
	return c, nil
}

type socks4Outbound struct {
	config  socks4Config
	policy  proxyPolicy
	mu      sync.Mutex
	closed  bool
	drained chan struct{}
	flows   map[*socks4Flow]context.CancelFunc
}

type socks4Flow struct{ token byte }

func newSocks4Outbound(payload []byte) (*socks4Outbound, error) {
	config, err := decodeSocks4Config(payload)
	if err != nil {
		return nil, err
	}
	return &socks4Outbound{
		config: config, flows: make(map[*socks4Flow]context.CancelFunc), drained: make(chan struct{}),
	}, nil
}

func (s *socks4Outbound) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if len(s.flows) == 0 {
		close(s.drained)
	}
	for _, cancel := range s.flows {
		cancel()
	}
	return nil
}

func (s *socks4Outbound) process(ctx context.Context, link *proxyLink, dialer internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 || outbounds[len(outbounds)-1] == nil || link == nil ||
		link.Reader == nil || link.Writer == nil || dialer == nil {
		return errSocks4Target
	}
	target := outbounds[len(outbounds)-1].Target
	if !target.IsValid() || target.Network != xnet.Network_TCP || target.Address == nil {
		return errSocks4Target
	}
	host := target.Address.String()
	request, err := socks4Request(host, uint16(target.Port), s.config.UserID, *s.config.RemoteDNS)
	clear(request)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	flow := &socks4Flow{}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		cancel()
		return net.ErrClosed
	}
	s.flows[flow] = cancel
	s.mu.Unlock()
	defer func() {
		cancel()
		s.mu.Lock()
		delete(s.flows, flow)
		// Сокет уже закрыт, оба направления передачи и обработчик
		// отмены завершены. После Close новые потоки не принимаются.
		if s.closed && len(s.flows) == 0 {
			close(s.drained)
		}
		s.mu.Unlock()
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	peer := xnet.TCPDestination(xnet.IPAddress(s.config.Address.AsSlice()), xnet.Port(s.config.Port))
	conn, err := dialer.Dial(ctx, peer)
	if err != nil {
		return errSocks4Handshake
	}
	defer conn.Close()
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(interrupted)
		_ = conn.Close()
		_ = common.Interrupt(link.Reader)
		_ = common.Interrupt(link.Writer)
	})
	defer func() {
		if !stop() {
			<-interrupted
		}
	}()
	// The handshake uses the same protected socket but does not inflate
	// the application payload counters maintained by proxyman.
	raw := stat.TryUnwrapStatsConn(conn)
	if err := socks4Connect(ctx, raw, host, uint16(target.Port), s.config.UserID, *s.config.RemoteDNS); err != nil {
		return err
	}
	timeouts := s.policy.ForLevel(0).Timeouts
	timer := signal.CancelAfterInactivity(ctx, cancel, timeouts.ConnectionIdle)
	defer timer.SetTimeout(0)
	done := make(chan error, 2)
	go func() {
		err := buf.Copy(link.Reader, buf.NewWriter(conn), buf.UpdateActivity(timer))
		if err == nil {
			if half, ok := raw.(interface{ CloseWrite() error }); ok {
				err = half.CloseWrite()
			} else {
				err = errSocks4Handshake
			}
		}
		timer.SetTimeout(timeouts.DownlinkOnly)
		done <- err
	}()
	go func() {
		err := buf.Copy(buf.NewReader(conn), link.Writer, buf.UpdateActivity(timer))
		if err == nil {
			err = common.Close(link.Writer)
		}
		timer.SetTimeout(timeouts.UplinkOnly)
		done <- err
	}()
	// Join both pumps; cancellation interrupts both the socket and Link.
	var result error
	for remaining := 2; remaining > 0; remaining-- {
		err := <-done
		if err != nil && result == nil {
			result = err
			cancel()
		}
	}
	if ctx.Err() != nil && result == nil {
		return ctx.Err()
	}
	return result
}
