//go:build linux

package bridge

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Системный dial принял отмену, но не вернулся до истечения срока Stop.
type blockedSocks4Dialer struct {
	internet.Dialer
	started, cancelled, release chan struct{}
}

func (d *blockedSocks4Dialer) Dial(ctx context.Context, _ xnet.Destination) (stat.Connection, error) {
	close(d.started)
	select {
	case <-ctx.Done():
		close(d.cancelled)
		<-d.release
	case <-d.release:
	}
	return nil, net.ErrClosed
}

func TestSocks4CleanupTimeout(t *testing.T) {
	setup(t)
	config := socks4BridgeConfig(1080, false)
	if err := Start(config, NoTun, &recorder{}); err != nil {
		t.Fatal(err)
	}
	manager := current.GetFeature(outbound.ManagerType()).(outbound.Manager)
	handler := manager.GetHandler(proxyTag).(proxy.GetOutbound).GetOutbound().(*socks4Outbound)
	d := &blockedSocks4Dialer{started: make(chan struct{}), cancelled: make(chan struct{}), release: make(chan struct{})}
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: xnet.TCPDestination(xnet.LocalHostIP, 80)}})
	link := &proxyLink{Reader: buf.NewReader(bytes.NewReader(nil)), Writer: buf.NewWriter(io.Discard)}
	done := make(chan struct{})
	go func() { defer close(done); _ = handler.Process(ctx, link, d) }()
	defer func() {
		close(d.release)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("не завершился задержанный dial")
		}
		mu.Lock()
		cleanupUncertain = nil // Только для изоляции теста, в приложении сброса нет.
		mu.Unlock()
	}()
	select {
	case <-d.started:
	case <-time.After(2 * time.Second):
		t.Fatal("не началось подключение SOCKS4")
	}
	first := Stop()
	if kindOf(t, first) != KindCleanup || !Occupied() || Running() {
		t.Fatal("нет запрета после неподтверждённой остановки")
	}
	select {
	case <-d.cancelled:
	default:
		t.Fatal("Stop не отменил подключение SOCKS4")
	}
	if Stop() != first {
		t.Fatal("повторный Stop потерял причину запрета")
	}
	if err := Start(config, NoTun, &recorder{}); kindOf(t, err) != KindRunning {
		t.Fatal("разрешён повторный запуск")
	}
}
