//go:build linux || windows

package bridge

import (
	"context"
	"net"

	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	xhttp "github.com/xtls/xray-core/proxy/http"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/grpc"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tcp"
	"github.com/xtls/xray-core/transport/internet/tls"
)

const xhttpNetwork = "splithttp"
const rawNetwork = "tcp"

type connectTimeout = policy.Timeout

func init() {
	common.Must(internet.RegisterProtocolConfigCreator(managedGRPC, func() interface{} { return &grpc.Config{} }))
	common.Must(internet.RegisterTransportDialer(managedGRPC, guardStreamDial(guardGRPCStream(grpc.Dial))))
	common.Must(internet.RegisterProtocolConfigCreator(managedHTTPS, func() interface{} { return &tcp.Config{} }))
	common.Must(internet.RegisterTransportDialer(managedHTTPS, dialHTTPSConnect))
}

// При ошибке рукопожатия tcp.Dial возвращает только ошибку. Сохраняем
// сокет до завершения TLS, чтобы сразу закрыть его и при таком исходе.
// Временная копия настроек нужна отдельно для каждого вызова. Списки
// масок пусты, создание самого сокета остаётся за DialSystem Xray.
func dialHTTPSConnect(ctx context.Context, dest xnet.Destination, stream *internet.MemoryStreamConfig) (stat.Connection, error) {
	local := *stream
	var pending net.Conn
	capture := func(ctx context.Context, target xnet.Destination) (net.Conn, error) {
		conn, err := internet.DialSystem(ctx, target, stream.SocketSettings)
		pending = conn
		return conn, err
	}
	local.FinalMask = finalmask.NewFinalMask(nil, nil, capture, nil, nil, nil)
	conn, err := tcp.Dial(ctx, dest, &local)
	if err != nil && pending != nil {
		_ = pending.Close()
	}
	if err == nil {
		secure, ok := conn.(tls.Interface)
		if !ok || !connectProtocolAllowed(stream, secure.NegotiatedProtocol()) {
			_ = conn.Close()
			return nil, errHTTPSConnect
		}
	}
	return conn, err
}

func newHTTPSConnect(ctx context.Context, cfg *xhttp.ClientConfig) (*httpsConnect, error) {
	manager := core.MustFromContext(ctx).GetFeature(policy.ManagerType()).(policy.Manager)
	return createHTTPSConnect(manager, cfg)
}

func (c *httpsConnect) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	return c.process(ctx, link, dialer)
}
