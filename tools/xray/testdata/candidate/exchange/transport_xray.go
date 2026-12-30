//go:build linux

package bridge

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy"
	xhttp "github.com/xtls/xray-core/proxy/http"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/raw"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	"google.golang.org/protobuf/proto"
)

const xhttpNetwork = "xhttp"
const rawNetwork = "raw"

type connectTimeout = policy.Timeout

func init() {
	registerTransport(managedGRPC, "grpc", sessionDialer("grpc"))
	registerTransport(managedXHTTP, xhttpNetwork, sessionDialer(xhttpNetwork))
	registerTransport(managedHTTPS, rawNetwork, internet.DialerFromFunc(dialHTTPSConnect))
	registerOutbound(func() proto.Message { return new(serial.TypedMessage) },
		func(parent *outbound.Handler, p proxyPolicy, message proto.Message) (proxy.Outbound, error) {
			msg := message.(*serial.TypedMessage)
			if parent.StreamSettings.ProtocolName != managedHTTPS || msg.Type != serial.GetMessageType(&xhttp.ClientConfig{}) {
				return nil, errHTTPSConfig
			}
			cfg := new(xhttp.ClientConfig)
			if err := proto.Unmarshal(msg.Value, cfg); err != nil {
				return nil, errHTTPSConfig
			}
			client, err := createHTTPSConnect(p, cfg)
			if err != nil {
				return nil, err
			}
			return &connectHandler{client, parent}, nil
		})
}

// В 26.12.22 транспорт создаётся один раз на исходящий. Обёртка
// регистрирует отдельное имя только для клиента, сохраняя исходный
// тип настроек. Слушатели Xray не меняются.
func registerTransport(name, base string, create internet.NewDialerFunc) {
	if _, ok := core.Transports[name]; ok {
		panic("мост: имя транспорта уже занято")
	}
	t := core.Transports[base]
	if t.NewConfig == nil || t.NewDialer == nil || create == nil {
		panic("мост: нет базового транспорта")
	}
	core.Transports[name] = internet.Transport{NewConfig: t.NewConfig, NewDialer: create}
}

type managedDialer struct {
	inner    internet.Dialer
	settings *internet.MemoryStreamConfig
	dial     streamDial
}

func sessionDialer(name string) internet.NewDialerFunc {
	create := core.Transports[name].NewDialer
	return func(ctx context.Context, settings *internet.MemoryStreamConfig) (internet.Dialer, error) {
		owner, err := beginTransportDial(settings.SocketSettings)
		if err != nil {
			return nil, err
		}
		defer owner.dials.Done()
		inner, err := create(ctx, settings)
		if err != nil {
			return nil, err
		}
		dial := func(ctx context.Context, dest xnet.Destination, _ *internet.MemoryStreamConfig) (stat.Connection, error) {
			return inner.Dial(ctx, dest)
		}
		if name == "grpc" {
			dial = guardGRPCStream(dial)
		}
		return &managedDialer{inner, settings, guardStreamDial(dial)}, nil
	}
}

func (d *managedDialer) Dial(ctx context.Context, dest xnet.Destination) (stat.Connection, error) {
	return d.dial(ctx, dest, d.settings)
}

// Закрываем кеш вместе с обработчиком Xray. Вызов только для
// отдельного исходящего, без обращения к глобальному реестру клиента.
func (d *managedDialer) Close() error { return common.Close(d.inner) }

type transportLifetime struct{}

func (transportLifetime) Start() error { return nil }

func (transportLifetime) Close() error { return retireTransportSession() }

// В новой версии DialTCP сам вызывает DialSystem. Локальный наблюдатель
// сохраняет сокет до завершения TLS и передаёт его без изменений.
type connectSocket struct{ conn net.Conn }

func (s *connectSocket) WrapConnClient(_ context.Context, c net.Conn, _ *xnet.Destination, _ *internet.MaskDialer) (net.Conn, error) {
	s.conn = c
	return c, nil
}

func (*connectSocket) WrapConnServer(context.Context, net.Conn) (net.Conn, error) {
	return nil, errHTTPSConfig
}

func dialHTTPSConnect(ctx context.Context, dest xnet.Destination, stream *internet.MemoryStreamConfig) (stat.Connection, error) {
	if stream.HasMasks() {
		return nil, errHTTPSConfig
	}
	local := *stream
	pending := new(connectSocket)
	local.FinalMask = internet.NewFinalMask([]internet.TCPMask{pending}, nil, stream.SocketSettings)
	local.OwnerCtx = stream.OwnerCtx
	conn, err := raw.Dial(ctx, dest, &local)
	if err != nil {
		if pending.conn != nil {
			_ = pending.conn.Close()
		}
		return nil, err
	}
	secure, ok := conn.(tls.Interface)
	if !ok || !connectProtocolAllowed(stream, secure.NegotiatedProtocol()) {
		_ = conn.Close()
		return nil, errHTTPSConnect
	}
	return conn, nil
}

type connectHandler struct {
	*httpsConnect
	parent *outbound.Handler
}

func (s *connectHandler) Dial(ctx context.Context, dest xnet.Destination) (stat.Connection, error) {
	conn, err := s.parent.Transport.Dial(ctx, dest)
	if err != nil {
		return nil, err
	}
	return s.parent.WrapStatConn(conn), nil
}

func (s *connectHandler) Process(ctx context.Context, link *proxyLink) error {
	return s.process(ctx, link, s)
}

func (s *connectHandler) Close() error {
	_ = s.httpsConnect.Close()
	select {
	case <-s.drained:
		return nil
	case <-time.After(2 * time.Second):
		return errors.New("остановка HTTPS CONNECT не подтверждена (D-199)")
	}
}
