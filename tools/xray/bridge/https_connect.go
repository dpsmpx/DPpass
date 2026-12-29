//go:build linux || windows

package bridge

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/proxy"
	xhttp "github.com/xtls/xray-core/proxy/http"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tcp"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http2"
)

var (
	errHTTPSConfig  = errors.New("мост: настройки HTTPS CONNECT вне формата DPpass (D-223)")
	errHTTPSConnect = errors.New("мост: не удалось открыть туннель HTTPS CONNECT")
)

const managedHTTPS = "dppass-https-connect"

func init() {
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

// Без согласованного ALPN допустим только обычный HTTP/1.1. Проверяем
// выбор и для отпечатков TLS, которые сами формируют список протоколов.
func connectProtocolAllowed(stream *internet.MemoryStreamConfig, negotiated string) bool {
	if negotiated == "" {
		negotiated = "http/1.1"
	}
	if negotiated != "http/1.1" && negotiated != "h2" {
		return false
	}
	protocols := tls.ConfigFromStreamSettings(stream).GetNextProtocol()
	return len(protocols) == 0 || slices.Contains(protocols, negotiated)
}

// D-223. Проверяем и при частичной валидации во время сеанса.
// Без явного списка выбор протокола остаётся за TLS.
func validConnectALPN(stream *internet.StreamConfig) bool {
	raw, err := stream.GetEffectiveSecuritySettings()
	cfg, ok := raw.(*tls.Config)
	if err != nil || !ok {
		return false
	}
	offer := cfg.GetNextProtocol()
	if len(offer) > 2 || (len(offer) == 2 && offer[0] == offer[1]) {
		return false
	}
	for _, protocol := range offer {
		if protocol != "http/1.1" && protocol != "h2" {
			return false
		}
	}
	return true
}

// У штатного обработчика Xray кэш HTTP/2 общий для всего процесса.
// Маркер действует только внутри проверенной копии конфигурации.
func prepareHTTPSConnect(cfg *core.Config) error {
	for _, out := range cfg.Outbound {
		if out.ProxySettings.GetType() != serial.GetMessageType(&xhttp.ClientConfig{}) || out.SenderSettings == nil {
			continue
		}
		raw, err := out.SenderSettings.GetInstance()
		if err != nil {
			return errHTTPSConfig
		}
		sender, ok := raw.(*proxyman.SenderConfig)
		if !ok {
			return errHTTPSConfig
		}
		stream := sender.StreamSettings
		if stream == nil || stream.SecurityType == "" {
			continue
		}
		if stream.GetEffectiveProtocol() != "tcp" || stream.SecurityType != serial.GetMessageType(&tls.Config{}) ||
			len(stream.Tcpmasks) != 0 || len(stream.Udpmasks) != 0 || !validConnectALPN(stream) {
			return errHTTPSConfig
		}
		useStreamDialer(stream, managedHTTPS)
		out.SenderSettings = serial.ToTypedMessage(sender)
		out.ProxySettings = serial.ToTypedMessage(out.ProxySettings)
	}
	return nil
}

// Один объект на исходящий профиль, включая каждый маршрут сервиса.
// Под блокировкой только допуск, отзыв и ссылка на общий канал профиля.
type httpsConnect struct {
	peer     xnet.Destination
	auth     string
	timeouts policy.Timeout
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	pool     *http2.ClientConn
	flows    sync.WaitGroup
	drained  chan struct{}
}

func newHTTPSConnect(ctx context.Context, cfg *xhttp.ClientConfig) (*httpsConnect, error) {
	if cfg.Server == nil || cfg.Server.Address == nil || cfg.Server.Port == 0 || len(cfg.Header) != 0 {
		return nil, errHTTPSConfig
	}
	server, err := protocol.NewServerSpecFromPB(cfg.Server)
	if err != nil || server.User == nil {
		return nil, errHTTPSConfig
	}
	account, ok := server.User.Account.(*xhttp.Account)
	if !ok || account.Username == "" {
		return nil, errHTTPSConfig
	}
	manager := core.MustFromContext(ctx).GetFeature(policy.ManagerType()).(policy.Manager)
	lifetime, cancel := context.WithCancel(context.Background())
	return &httpsConnect{
		peer:     server.Destination,
		auth:     "Basic " + base64.StdEncoding.EncodeToString([]byte(account.Username+":"+account.Password)),
		timeouts: manager.ForLevel(server.User.Level).Timeouts,
		ctx:      lifetime, cancel: cancel, drained: make(chan struct{}),
	}, nil
}

// При Stop отзываем все выходы до ожидания первого из них. Новый запуск
// невозможен, пока запросы, в том числе выполняющие dial, не завершены.
func retireHTTPSConnect(inst *core.Instance) error {
	manager, ok := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !ok {
		return nil
	}
	var pending []<-chan struct{}
	for _, handler := range manager.ListHandlers(context.Background()) {
		if h, ok := handler.(proxy.GetOutbound); ok {
			if c, ok := h.GetOutbound().(*httpsConnect); ok {
				c.Close()
				pending = append(pending, c.drained)
			}
		}
	}
	if len(pending) == 0 {
		return nil
	}
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for _, done := range pending {
		select {
		case <-done:
		case <-timer.C:
			return errors.New("остановка HTTPS CONNECT не подтверждена (D-199)")
		}
	}
	return nil
}

func (c *httpsConnect) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ctx.Err() == nil {
		c.cancel()
		client := c.pool
		c.pool = nil
		go func() {
			if client != nil {
				_ = client.Close()
			}
			c.flows.Wait()
			close(c.drained)
		}()
	}
	return nil
}

func (c *httpsConnect) Process(parent context.Context, link *transport.Link, dialer internet.Dialer) error {
	chain := session.OutboundsFromContext(parent)
	if len(chain) == 0 || chain[len(chain)-1] == nil {
		return errHTTPSConnect
	}
	ob := chain[len(chain)-1]
	if !ob.Target.IsValid() || ob.Target.Network != xnet.Network_TCP || ob.Target.Address == nil {
		return errHTTPSConnect
	}
	ob.Name, ob.CanSpliceCopy = "http", 2
	c.mu.Lock()
	if c.ctx.Err() != nil {
		c.mu.Unlock()
		return net.ErrClosed
	}
	c.flows.Add(1)
	client := c.pool
	c.mu.Unlock()
	defer c.flows.Done()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()

	// Ограничение охватывает TLS и ожидание ответа прокси. Контекст
	// HTTP/2 остаётся действовать на протяжении передачи в обе стороны.
	timeout := time.AfterFunc(c.timeouts.Handshake, cancel)
	defer timeout.Stop()
	req := (&http.Request{Method: http.MethodConnect, Host: ob.Target.NetAddr(),
		URL: &url.URL{Host: ob.Target.NetAddr()}, Header: make(http.Header)}).WithContext(ctx)
	req.Header.Set("Proxy-Authorization", c.auth)
	if client == nil || !client.CanTakeNewRequest() {
		if client != nil && client.State().Closed {
			c.mu.Lock()
			if c.pool == client {
				c.pool = nil
			}
			c.mu.Unlock()
		}
		conn, err := dialer.Dial(ctx, c.peer)
		if err != nil {
			return errHTTPSConnect
		}
		closeConn := sync.OnceFunc(func() { _ = conn.Close() })
		interrupt := context.AfterFunc(ctx, closeConn)
		secure, ok := stat.TryUnwrapStatsConn(conn).(tls.Interface)
		if !ok {
			interrupt()
			closeConn()
			return errHTTPSConnect
		}
		switch secure.NegotiatedProtocol() {
		case "", "http/1.1":
			defer interrupt()
			defer closeConn()
			return c.http1(ctx, cancel, timeout, link, req, conn)
		case "h2":
			client, err = (&http2.Transport{IdleConnTimeout: c.timeouts.ConnectionIdle}).NewClientConn(conn)
			if !interrupt() || err != nil {
				closeConn()
				return errHTTPSConnect
			}
			c.mu.Lock()
			if c.ctx.Err() != nil {
				c.mu.Unlock()
				_ = client.Close()
				return net.ErrClosed
			}
			if c.pool == nil {
				c.pool = client
			} else {
				// При одновременном открытии не заменяем канал, на
				// котором уже работают другие потоки этого профиля.
				defer client.Close()
			}
			c.mu.Unlock()
		default:
			interrupt()
			closeConn()
			return errHTTPSConnect
		}
	}
	reader, writer := io.Pipe()
	defer writer.Close()
	defer reader.Close()
	req.Body = reader
	resp, err := client.RoundTrip(req)
	if err != nil {
		return errHTTPSConnect
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !timeout.Stop() {
		return errHTTPSConnect
	}
	return c.copyTunnel(ctx, cancel, link, resp.Body, writer, writer.Close)
}

func (c *httpsConnect) http1(ctx context.Context, cancel context.CancelFunc, timeout *time.Timer, link *transport.Link, req *http.Request, conn net.Conn) error {
	if err := req.Write(conn); err != nil {
		return errHTTPSConnect
	}
	// Первые данные цели могут прийти в одном чтении с заголовками.
	limit := &io.LimitedReader{R: conn, N: 64 << 10}
	reader := bufio.NewReader(limit)
	resp, err := http.ReadResponse(reader, req)
	if err != nil || resp.StatusCode != http.StatusOK || !timeout.Stop() {
		return errHTTPSConnect
	}
	limit.N = math.MaxInt64
	return c.copyTunnel(ctx, cancel, link, reader, conn, func() error {
		if half, ok := stat.TryUnwrapStatsConn(conn).(interface{ CloseWrite() error }); ok {
			return half.CloseWrite()
		}
		return nil
	})
}

func (c *httpsConnect) copyTunnel(ctx context.Context, cancel context.CancelFunc, link *transport.Link, down io.Reader, up io.Writer, closeWrite func() error) error {
	timer := signal.CancelAfterInactivity(ctx, cancel, c.timeouts.ConnectionIdle)
	defer timer.SetTimeout(0)
	stop := context.AfterFunc(ctx, func() {
		_ = common.Interrupt(link.Reader)
		_ = common.Interrupt(link.Writer)
	})
	defer stop()
	done := make(chan error, 2)
	go func() {
		err := buf.Copy(link.Reader, buf.NewWriter(up), buf.UpdateActivity(timer))
		if err == nil {
			err = closeWrite()
		}
		timer.SetTimeout(c.timeouts.DownlinkOnly)
		done <- err
	}()
	go func() {
		err := buf.Copy(buf.NewReader(down), link.Writer, buf.UpdateActivity(timer))
		if err == nil {
			err = common.Close(link.Writer)
		}
		timer.SetTimeout(c.timeouts.UplinkOnly)
		done <- err
	}()
	first := <-done
	if first != nil {
		cancel()
	}
	second := <-done
	return errors.Join(first, second)
}
