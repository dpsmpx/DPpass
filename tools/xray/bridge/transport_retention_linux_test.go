//go:build linux && dppass_retention

package bridge

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
	"weak"

	"github.com/xtls/xray-core/transport/internet"
)

// Один процесс, один транспорт и один адрес для 93 последовательных
// сеансов. Слабые ссылки позволяют наблюдать за самими настройками,
// не продлевая их жизнь и не меняя код или кеши Xray.
type retentionDial func(*testing.T, context.Context) (*internet.MemoryStreamConfig, net.Conn, func())
type retentionProbe func(*testing.T, func(string))

func TestTransportRetentionComparison(t *testing.T) {
	mode := os.Getenv("DPPASS_RETENTION_MODE")
	name, alpn := mode, "h2"
	switch mode {
	case "grpc", "xhttp":
	case "xhttp3":
		name, alpn = "xhttp", "h3"
	default:
		t.Fatal("неизвестный режим замера памяти")
	}
	var streams map[string]json.RawMessage
	if err := json.Unmarshal(readNetworkFixture(t, "xray-transport-session.json"), &streams); err != nil {
		t.Fatal(err)
	}
	fields := streams[name]
	if len(fields) < 3 || fields[0] != '{' {
		t.Fatal("нет настроек транспорта")
	}
	var refs []weak.Pointer[internet.MemoryStreamConfig]
	sample := func(stage string) {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		live := 0
		for _, ref := range refs {
			if ref.Value() != nil {
				live++
			}
		}
		sockets := 0
		files, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		for _, fd := range files {
			path, err := os.Readlink("/proc/self/fd/" + fd.Name())
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if strings.HasPrefix(path, "socket:") {
				sockets++
			}
		}
		fmt.Printf("retention mode=%s stage=%s sessions=%d live_settings=%d goroutines=%d heap_bytes=%d sockets=%d\n", mode, stage, len(refs), live, runtime.NumGoroutine(), m.HeapAlloc, sockets)
	}
	var probe retentionProbe
	if !t.Run("server", func(t *testing.T) {
		peer := newTransportPeer(t, string(fields[1:len(fields)-1]), alpn)
		var dial retentionDial
		dial, probe = retentionOpener(t, peer, mode)
		for i := 1; i <= 93; i++ {
			if !t.Run(fmt.Sprint(i), func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				stream, c, stop := dial(t, ctx)
				refs = append(refs, weak.Make(stream))
				peer.echo(t, c, byte(i))
				owner := activeTransport.Load()
				if owner == nil || transportOwnerID(stream.SocketSettings) != owner.id {
					t.Fatal("неверный владелец транспорта")
				}
				sockets := snapshotTransportSockets(t, owner, alpn == "h3")
				if len(sockets) == 0 {
					t.Fatal("у транспорта нет физического сокета")
				}
				stop()
				if activeTransport.Load() != nil {
					t.Fatal("после остановки остался владелец")
				}
				for _, s := range sockets {
					if s.Control(func(uintptr) {}) == nil {
						t.Fatal("после остановки остался открытый сокет")
					}
				}
			}) {
				t.FailNow()
			}
			if i%30 == 3 {
				sample("active-server")
			}
		}
	}) {
		t.FailNow()
	}
	time.Sleep(2 * time.Second)
	sample("idle-2s")
	time.Sleep(65 * time.Second)
	sample("idle-67s")
	if mode == "xhttp" {
		// В обеих версиях ConnIdleTimeout для HTTP/2 равен 300 с.
		// Даём таймерам отработать перед заключительным замером.
		time.Sleep(240 * time.Second)
		sample("idle-307s")
	}
	if probe != nil {
		probe(t, sample)
	}
}
