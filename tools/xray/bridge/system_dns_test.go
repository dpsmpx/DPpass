//go:build linux || windows

package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/dns/localdns"
	"github.com/xtls/xray-core/transport/internet"
)

// Отдельный процесс для каждой конфигурации. Хук Xray действует на весь
// процесс, а после тайм-аута по D-199 повторный запуск запрещён.
func TestSystemDNSStop(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"localhost", "empty", "implicit", "mixed", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			if os.Getenv("DPPASS_TEST_SYSTEM_DNS") == mode {
				runSystemDNSStop(t, mode)
				return
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestSystemDNSStop$/^"+mode+"$", "-test.v")
			cmd.Env = append(os.Environ(), "DPPASS_TEST_SYSTEM_DNS="+mode)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("стенд системного DNS: %v\n%s", err, out)
			}
			t.Logf("%s", out)
		})
	}
}

func systemDNSConfig(t *testing.T, mode string) []byte {
	t.Helper()
	// native.py запускает bridge.test.exe из tools/xray, go test — из bridge.
	path := "../../tests/data/network/xray-system-dns.json"
	if os.Getenv("DPPASS_TEST_UNDER_WINE") != "1" {
		path = "../" + path
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]json.RawMessage
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	switch mode {
	case "empty":
		cfg["dns"] = json.RawMessage(`{}`)
	case "implicit":
		delete(cfg, "dns")
	case "mixed":
		cfg["dns"] = json.RawMessage(`{"disableFallbackIfMatch":true,"servers":[
            {"address":"127.0.0.1","port":10553,"domains":["full:udp.test"],"skipFallback":true,"finalQuery":true},
            {"address":"localhost","finalQuery":true}]}`)
	}
	out, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func runSystemDNSStop(t *testing.T, mode string) {
	if err := SetAssetDir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	config := systemDNSConfig(t, mode)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	// localdns.Client передаёт ошибку из Control в net.Dialer до connect.
	// Реальные вызовы A/AAAA задерживаются без отправки пакетов.
	if err := internet.RegisterDialerController(func(_, _ string, _ syscall.RawConn) error {
		once.Do(func() { close(entered) })
		<-release
		return net.ErrClosed
	}); err != nil {
		t.Fatal(err)
	}

	start := func() dns.Client {
		if err := Start(config, NoTun, nil); err != nil {
			t.Fatal(err)
		}
		return current.GetFeature(dns.ClientType()).(dns.Client)
	}
	v4 := dns.IPOption{IPv4Enable: true}
	checkLoopback := func(r dns.Client) {
		ips, _, err := r.LookupIP("127.0.0.1", v4)
		if err != nil || len(ips) != 1 || !ips[0].IsLoopback() {
			t.Fatalf("запрос действующей сессии: %v, %v", ips, err)
		}
	}
	resolver := start()
	checkLoopback(resolver)
	hookCount := func() int {
		internet.ControllersLock.Lock()
		defer internet.ControllersLock.Unlock()
		return len(internet.Controllers)
	}
	initial := hookCount()
	checkHooks := func() {
		deadline := time.Now().Add(time.Second)
		for hookCount() != initial {
			if time.Now().After(deadline) {
				t.Fatal("после завершения поиска остались хуки остановленного ядра")
			}
			time.Sleep(time.Millisecond)
		}
	}
	if runtime.GOOS == "windows" {
		// Как при запуске Wintun, в процессе появился ещё один хук.
		if err := internet.RegisterDialerController(func(_, _ string, _ syscall.RawConn) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := resolver.LookupIP("blocked.dppass.test", v4)
		done <- err
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("системный запрос обошёл стенд: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("системный запрос не начался")
	}
	stopped := make(chan error, 1)
	begin := time.Now()
	go func() { stopped <- Stop() }()
	// Пока старый запрос удерживается, новый должен получить отказ.
	for {
		select {
		case err := <-stopped:
			t.Fatalf("Stop вернулся до завершения системного запроса через %v: %v", time.Since(begin), err)
		case <-time.After(time.Millisecond):
		}
		if _, _, err := resolver.LookupIP("127.0.0.1", v4); errors.Is(err, net.ErrClosed) {
			break
		}
	}
	if mode == "timeout" {
		first := <-stopped
		elapsed := time.Since(begin)
		var failure *Error
		if !errors.As(first, &failure) || failure.Kind != KindCleanup || elapsed < 2*time.Second || elapsed > 5*time.Second {
			t.Fatalf("неподтверждённая остановка через %v: %v", elapsed, first)
		}
		t.Logf("Stop при удержании системного запроса: %v", elapsed)
		if runtime.GOOS == "windows" && hookCount() != initial+1 {
			t.Fatal("хуки удалены во время системного поиска")
		}
		close(release)
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("поздний ответ: %v", err)
		}
		checkHooks()
		if Stop() != first || !Occupied() || Running() {
			t.Fatal("потеряно состояние D-199")
		}
		err := Start(config, NoTun, nil)
		if !errors.As(err, &failure) || failure.Kind != KindRunning {
			t.Fatalf("повторный запуск: %v", err)
		}
		return
	}
	close(release)
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("поздний ответ: %v", err)
	}
	if err := <-stopped; err != nil || Occupied() {
		t.Fatalf("остановка: %v", err)
	}
	t.Logf("Stop при освобождении системного запроса: %v", time.Since(begin))
	checkHooks()
	checkLoopback(start())
	if _, _, err := resolver.LookupIP("127.0.0.1", v4); !errors.Is(err, net.ErrClosed) {
		t.Fatal("старый резолвер снова принимает запросы")
	}
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
}

// Два успешных ответа уже получены, но возвращаются в разное время.
type delayedSystemDNS struct{ dns.Client }

func (d delayedSystemDNS) LookupIP(name string, opt dns.IPOption) ([]net.IP, uint32, error) {
	ips, ttl, err := d.Client.LookupIP(name, opt)
	if name == "127.0.0.1" {
		time.Sleep(time.Second)
	} else {
		time.Sleep(1999 * time.Millisecond)
	}
	return ips, ttl, err
}

func TestSystemDNSLateSuccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resolver := &sessionDNS{Client: delayedSystemDNS{localdns.New()}, drained: make(chan struct{})}
		for _, name := range []string{"127.0.0.1", "127.0.0.2"} {
			go func() {
				ips, ttl, err := resolver.LookupIP(name, dns.IPOption{IPv4Enable: true})
				if len(ips) != 0 || ttl != 0 || !errors.Is(err, net.ErrClosed) {
					t.Errorf("резолвер отдал поздний ответ %v, TTL %d, ошибка %v", ips, ttl, err)
				}
			}()
		}
		synctest.Wait()
		begin := time.Now()
		if err := resolver.Close(); err != nil || time.Since(begin) != 1999*time.Millisecond {
			t.Fatalf("остановка до возврата обоих ответов через %v: %v", time.Since(begin), err)
		}
	})
}
