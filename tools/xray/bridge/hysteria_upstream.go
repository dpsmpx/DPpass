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
	"strings"
	"sync"

	hy "github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/quic-go/quicvarint"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/net/http/httpguts"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const upstreamHysteriaProtocol = "dppass:upstream-hysteria2"

type upstreamHysteriaConfig struct {
	Address    netip.Addr `json:"address"`
	Port       uint16     `json:"port"`
	Auth       string     `json:"auth"`
	ServerName string     `json:"server_name"`
}

// Оба клиента отправляют пароль в поле Hysteria-Auth запроса HTTP/3.
// Не передаём недопустимое значение в транспорт или текст ошибки.
func validHysteriaAuth(auth string) bool {
	return auth != "" && httpguts.ValidHeaderFieldValue(auth)
}

func checkHysteriaStream(stream *conf.StreamConfig) error {
	if stream == nil || stream.Security != "tls" || stream.HysteriaSettings == nil ||
		!validHysteriaAuth(stream.HysteriaSettings.Auth) {
		return fail(KindConfig, "мост: Hysteria 2 требует TLS и допустимый пароль")
	}
	if tls := stream.TLSSettings; tls != nil {
		if tls.Fingerprint != "" || (tls.ALPN != nil && (len(*tls.ALPN) != 1 || (*tls.ALPN)[0] != "h3")) {
			return fail(KindConfig, "мост: Hysteria 2 поддерживает только h3 без отпечатка TLS")
		}
	}
	return nil
}

func decodeUpstreamHysteria(payload []byte) (upstreamHysteriaConfig, error) {
	var config upstreamHysteriaConfig
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil || !config.Address.IsValid() ||
		config.Address.Zone() != "" || config.Port == 0 || !validHysteriaAuth(config.Auth) {
		return config, errors.New("мост: неверные настройки Hysteria 2 upstream (D-134)")
	}
	return config, nil
}

func prepareUpstreamHysteria(config *conf.Config) (*serial.TypedMessage, error) {
	var selected *conf.OutboundDetourConfig
	for i := range config.OutboundConfigs {
		out := &config.OutboundConfigs[i]
		if out.Protocol != upstreamHysteriaProtocol {
			continue
		}
		if selected != nil || out.Tag != "proxy" || out.Settings == nil || out.StreamSetting != nil ||
			out.SendThrough != nil || out.ProxySettings != nil || out.MuxSettings != nil || out.TargetStrategy != "" {
			return nil, errors.New("мост: Hysteria 2 upstream доступен только для исходящего proxy (D-134)")
		}
		selected = out
	}
	if selected == nil {
		return nil, nil
	}
	for i := range config.OutboundConfigs {
		if out := &config.OutboundConfigs[i]; out != selected && out.Tag == selected.Tag {
			return nil, errors.New("мост: повторный тег proxy (D-134)")
		}
	}
	payload := *selected.Settings
	if _, err := decodeUpstreamHysteria(payload); err != nil {
		return nil, err
	}
	// Построение общих настроек и маршрутизации остаётся у Xray.
	selected.Protocol, selected.Settings = "blackhole", nil
	return serial.ToTypedMessage(wrapperspb.Bytes(payload)), nil
}

type upstreamHysteria struct {
	client           hy.Client
	socket           *upstreamHysteriaSocket
	policy           policy.Manager
	uplink, downlink stats.Counter
}

var _ proxy.Outbound = (*upstreamHysteria)(nil)

func init() {
	common.Must(common.RegisterConfig((*wrapperspb.BytesValue)(nil), func(ctx context.Context, message interface{}) (interface{}, error) {
		config, err := decodeUpstreamHysteria(message.(*wrapperspb.BytesValue).Value)
		if err != nil {
			return nil, err
		}
		socket := &upstreamHysteriaSocket{}
		out := &upstreamHysteria{socket: socket}
		if err := core.RequireFeatures(ctx, func(policies policy.Manager, counters stats.Manager) {
			out.policy = policies
			// Прямой вызов системного dialer не проходит счётчики proxyman.
			out.uplink, out.downlink = counters.GetCounter(uplinkCounter), counters.GetCounter(downlinkCounter)
		}); err != nil {
			return nil, err
		}
		if config.ServerName == "" {
			config.ServerName = config.Address.String()
		}
		out.client, err = hy.NewReconnectableClient(func() (*hy.Config, error) {
			return &hy.Config{
				ConnFactory: socket,
				ServerAddr:  net.UDPAddrFromAddrPort(netip.AddrPortFrom(config.Address, config.Port)),
				Auth:        config.Auth,
				TLSConfig:   hy.TLSConfig{ServerName: config.ServerName},
				// Запрос TCP проверяется при чтении, где действует отмена сессии Xray.
				FastOpen: true,
			}, nil
		}, nil, true)
		return out, err
	}))
}

// Сокет закрывается и во время аутентификации. В этот момент upstream
// держит блокировку клиента, поэтому сначала останавливаем сам сокет.
type upstreamHysteriaSocket struct {
	mu     sync.Mutex
	closed bool
	packet net.PacketConn
}

func (s *upstreamHysteriaSocket) New(addr net.Addr) (net.PacketConn, error) {
	remote := addr.(*net.UDPAddr)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, net.ErrClosed
	}
	if s.packet != nil {
		_ = s.packet.Close()
		s.packet = nil
	}
	dest := xnet.UDPDestination(xnet.IPAddress(remote.IP), xnet.Port(remote.Port))
	conn, err := internet.DialSystem(context.Background(), dest, nil)
	if err != nil {
		return nil, err
	}
	packet, ok := conn.(*xnet.PacketConnWrapper)
	if !ok {
		_ = conn.Close()
		return nil, errors.New("мост: системный dialer не открыл UDP-сокет")
	}
	s.packet = packet.PacketConn
	return s.packet, nil
}

func (s *upstreamHysteriaSocket) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.packet != nil {
		_ = s.packet.Close()
		s.packet = nil
	}
}

func (h *upstreamHysteria) Close() error {
	h.socket.close()
	return h.client.Close()
}

func (h *upstreamHysteria) Process(ctx context.Context, link *transport.Link, _ internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 || !outbounds[len(outbounds)-1].Target.IsValid() {
		return errors.New("Hysteria 2 upstream: нет адреса назначения")
	}
	target := outbounds[len(outbounds)-1].Target
	timeouts := h.policy.ForLevel(0).Timeouts
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := signal.CancelAfterInactivity(ctx, cancel, timeouts.ConnectionIdle)
	defer timer.SetTimeout(0)
	defer common.Interrupt(link.Reader)

	var upload, download func() error
	switch target.Network {
	case xnet.Network_TCP:
		conn, err := h.client.TCP(target.NetAddr())
		if err != nil {
			return errors.New("Hysteria 2 upstream: не удалось открыть TCP")
		}
		defer conn.Close()
		upload = func() error {
			return buf.Copy(link.Reader, buf.NewWriter(conn), buf.UpdateActivity(timer), buf.AddToStatCounter(h.uplink))
		}
		download = func() error {
			if err := buf.Copy(buf.NewReader(conn), link.Writer, buf.UpdateActivity(timer), buf.AddToStatCounter(h.downlink)); err != nil {
				return errors.New("Hysteria 2 upstream: ошибка чтения TCP")
			}
			return nil
		}
	case xnet.Network_UDP:
		conn, err := h.client.UDP()
		if err != nil {
			return errors.New("Hysteria 2 upstream: не удалось открыть UDP")
		}
		defer conn.Close()
		upload = func() error {
			// buf.Copy вызывает обработчики до записи, когда ещё неизвестно,
			// какие из датаграмм группы примет клиент.
			return buf.Copy(link.Reader, hysteriaDatagramWriter{conn: conn, target: target, uplink: h.uplink, activity: timer})
		}
		download = func() error {
			return buf.Copy(hysteriaDatagramReader{conn}, link.Writer, buf.UpdateActivity(timer), buf.AddToStatCounter(h.downlink))
		}
	default:
		return errors.New("Hysteria 2 upstream: требуется TCP или UDP")
	}
	send := func() error {
		defer timer.SetTimeout(timeouts.DownlinkOnly)
		return upload()
	}
	receive := func() error {
		defer timer.SetTimeout(timeouts.UplinkOnly)
		return download()
	}
	return task.Run(ctx, send, task.OnSuccess(receive, task.Close(link.Writer)))
}

type hysteriaDatagramWriter struct {
	conn     hy.HyUDPConn
	target   xnet.Destination
	uplink   stats.Counter
	activity signal.ActivityUpdater
}

// В core/v2 v2.12.2 SendMessage возвращает nil и при переполнении
// буфера сериализации, ещё до разбиения сообщения на датаграммы QUIC.
// internal/protocol.UDPMessage: 8 байт идентификаторов и полей фрагмента,
// длина адреса в QUIC varint, адрес с портом, затем полезные данные.
func hysteriaUDPDataLimit(addr string) int {
	const messageSize = 4096
	return messageSize - 8 - quicvarint.Len(uint64(len(addr))) - len(addr)
}

func hysteriaUDPPeer(dest xnet.Destination) bool {
	if dest.Network != xnet.Network_UDP || dest.Address == nil || dest.Port == 0 {
		return false
	}
	if dest.Address.Family().IsIP() {
		return !dest.Address.IP().IsUnspecified()
	}
	name := strings.TrimSuffix(dest.Address.Domain(), ".")
	return validServiceDomain(strings.ToLower(name))
}

func (w hysteriaDatagramWriter) WriteMultiBuffer(packets buf.MultiBuffer) error {
	defer buf.ReleaseMulti(packets)
	for _, packet := range packets {
		if packet == nil || packet.IsEmpty() {
			continue
		}
		dest := w.target
		if packet.UDP != nil {
			dest = *packet.UDP
		}
		if !hysteriaUDPPeer(dest) {
			continue
		}
		addr := dest.NetAddr()
		n := len(packet.Bytes())
		if n > hysteriaUDPDataLimit(addr) {
			continue
		}
		if err := w.conn.Send(packet.Bytes(), addr); err != nil {
			return errors.New("Hysteria 2 upstream: ошибка записи UDP")
		}
		if w.uplink != nil {
			w.uplink.Add(int64(n))
		}
		if w.activity != nil {
			w.activity.Update()
		}
	}
	return nil
}

type hysteriaDatagramReader struct{ conn hy.HyUDPConn }

// Не превращаем пустой адрес, пробелы или скобки вокруг имени
// в допустимый источник при разборе ответа.
func hysteriaUDPSource(source string) (xnet.Destination, bool) {
	var dest xnet.Destination
	if ap, err := netip.ParseAddrPort(source); err == nil {
		if ap.Addr().Zone() != "" {
			return dest, false
		}
		dest = xnet.UDPDestination(xnet.IPAddress(ap.Addr().AsSlice()), xnet.Port(ap.Port()))
	} else {
		host, port, err := net.SplitHostPort(source)
		if err != nil || strings.HasPrefix(source, "[") {
			return dest, false
		}
		p, err := xnet.PortFromString(port)
		if err != nil {
			return dest, false
		}
		dest = xnet.UDPDestination(xnet.DomainAddress(host), p)
	}
	return dest, hysteriaUDPPeer(dest)
}

func (r hysteriaDatagramReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	payload, source, err := r.conn.Receive()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, errors.New("Hysteria 2 upstream: ошибка чтения UDP")
	}
	dest, ok := hysteriaUDPSource(source)
	if !ok {
		return nil, errors.New("Hysteria 2 upstream: неверный адрес UDP-ответа")
	}
	packet := buf.FromBytes(payload)
	packet.UDP = &dest
	return buf.MultiBuffer{packet}, nil
}
