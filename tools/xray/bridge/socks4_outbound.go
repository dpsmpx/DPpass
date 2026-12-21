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
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const socks4Protocol = "dppass:socks4"

var errSocks4Config = errors.New("мост: неверные настройки SOCKS4 (D-192)")

type socks4Config struct {
	Address netip.Addr `json:"address"`
	Port uint16 `json:"port"`
	UserID string `json:"user_id"`
	RemoteDNS *bool `json:"remote_dns"`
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

func prepareSocks4(config *conf.Config) (*serial.TypedMessage, error) {
	var selected *conf.OutboundDetourConfig
	for i := range config.OutboundConfigs {
		out := &config.OutboundConfigs[i]
		if out.Protocol != socks4Protocol {
			continue
		}
		if selected != nil || out.Tag != "proxy" || out.Settings == nil ||
			out.StreamSetting != nil || out.SendThrough != nil || out.ProxySettings != nil ||
			out.MuxSettings != nil || out.TargetStrategy != "" {
			return nil, errSocks4Config
		}
		selected = out
	}
	if selected == nil {
		return nil, nil
	}
	for i := range config.OutboundConfigs {
		out := &config.OutboundConfigs[i]
		if out != selected && out.Tag == selected.Tag {
			return nil, errSocks4Config
		}
	}
	payload := *selected.Settings
	if _, err := decodeSocks4Config(payload); err != nil {
		return nil, err
	}
	selected.Protocol, selected.Settings = "blackhole", nil
	return serial.ToTypedMessage(wrapperspb.String(string(payload))), nil
}

type socks4Outbound struct {
	config socks4Config
	policy policy.Manager
	mu sync.Mutex
	closed bool
	flows map[*socks4Flow]context.CancelFunc
}

type socks4Flow struct{ token byte }

var _ proxy.Outbound = (*socks4Outbound)(nil)

func init() {
	common.Must(common.RegisterConfig((*wrapperspb.StringValue)(nil), func(ctx context.Context, message interface{}) (interface{}, error) {
		config, err := decodeSocks4Config([]byte(message.(*wrapperspb.StringValue).Value))
		if err != nil {
			return nil, err
		}
		out := &socks4Outbound{config: config, flows: make(map[*socks4Flow]context.CancelFunc)}
		if err := core.RequireFeatures(ctx, func(p policy.Manager) { out.policy = p }); err != nil {
			return nil, err
		}
		return out, nil
	}))
}

func (s *socks4Outbound) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for _, cancel := range s.flows {
		cancel()
	}
	return nil
}

func (s *socks4Outbound) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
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
	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
		_ = common.Interrupt(link.Reader)
		_ = common.Interrupt(link.Writer)
	})
	defer stop()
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
