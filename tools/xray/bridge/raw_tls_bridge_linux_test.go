//go:build linux

package bridge

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func TestRawTLSHandshakes(t *testing.T) {
	runRawHandshakes(t, testRawTLSHandshakes)
}

func TestRawRealityHandshakes(t *testing.T) {
	runRawHandshakes(t, testRawRealityHandshakes)
}

func runRawHandshakes(t *testing.T, run func(*testing.T, chan syscall.RawConn, rawStart)) {
	t.Helper()
	// Контроллер Xray нельзя снять или добавить после установки
	// защиты. Наблюдаем дескрипторы только в дочернем процессе.
	if os.Getenv("DPPASS_RAW_TLS_TEST") != "1" {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), exe, "-test.run=^"+t.Name()+"$", "-test.v", "-test.timeout=60s")
		cmd.Env = append(os.Environ(), "DPPASS_RAW_TLS_TEST=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("проверка рукопожатия: %v\n%s", err, out)
		}
		return
	}
	setup(t)
	sockets := make(chan syscall.RawConn, 2)
	if err := internet.RegisterDialerController(func(_, _ string, raw syscall.RawConn) error {
		select {
		case sockets <- raw:
			return nil
		default:
			return errors.New("лишний сокет TLS")
		}
	}); err != nil {
		t.Fatal(err)
	}
	run(t, sockets, func(t *testing.T, config, _ string) (rawTLSDial, func()) {
		if err := Start([]byte(config), NoTun, nil); err != nil {
			t.Fatal(err)
		}
		stop := sync.OnceFunc(func() {
			if err := Stop(); err != nil {
				t.Error(err)
			}
			if len(sockets) != 1 || (<-sockets).Control(func(uintptr) {}) == nil {
				t.Error("ожидался один закрытый сокет после Stop")
			}
		})
		t.Cleanup(stop)
		handler := current.GetFeature(outbound.ManagerType()).(outbound.Manager).GetHandler("proxy")
		raw, err := handler.SenderSettings().GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		stream, err := internet.ToMemoryStreamConfig(raw.(*proxyman.SenderConfig).StreamSettings)
		if err != nil {
			t.Fatal(err)
		}
		return func(ctx context.Context, dest xnet.Destination) (stat.Connection, error) {
			return internet.Dial(ctx, dest, stream)
		}, stop
	})
}
