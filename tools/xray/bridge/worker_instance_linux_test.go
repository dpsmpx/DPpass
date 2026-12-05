//go:build linux

package bridge

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// Test-only protobuf marker: the production JSON loader cannot select
// this adapter. The factory is registered once; ownership is never
// stored in a global variable or recovered from subscription settings.
type workerInstanceKey struct{}

const workerInstanceMarker uint64 = 0x445050415353

var (
	workerInstanceOnce sync.Once
	workerInstanceRegistration error
	errWorkerInstance = errors.New("worker instance: missing explicit generation")
)

func registerWorkerInstanceFixture(t *testing.T) {
	t.Helper()
	workerInstanceOnce.Do(func() {
		workerInstanceRegistration = common.RegisterConfig((*wrapperspb.UInt64Value)(nil),
			func(ctx context.Context, config interface{}) (interface{}, error) {
				h, ok := ctx.Value(workerInstanceKey{}).(*workerOutbound)
				if !ok || h == nil || h.mux == nil || config.(*wrapperspb.UInt64Value).Value != workerInstanceMarker {
					return nil, errWorkerInstance
				}
				return h, nil
			})
	})
	if workerInstanceRegistration != nil {
		t.Fatal(workerInstanceRegistration)
	}
}

func TestWorkerOutboundInstanceBinding(t *testing.T) {
	registerWorkerInstanceFixture(t)
	if _, err := common.CreateObject(context.Background(), wrapperspb.UInt64(workerInstanceMarker)); !errors.Is(err, errWorkerInstance) {
		t.Fatal("factory admitted an unbound generation", err)
	}

	// Two sequential instances must get different generations. The
	// existing Xray dispatcher and proxyman, not a direct Process call,
	// carry the data to the synthetic worker.
	for _, name := range []string{"first", "replacement"} {
		t.Run(name, func(t *testing.T) {
			setup(t)
			h, ctx := workerOutboundFixture(t, workerEcho)
			config, _, err := build(cfg(""))
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, out := range config.Outbound {
				if out.Tag == "proxy" {
					if found {
						t.Fatal("duplicate proxy")
					}
					found = true
					out.ProxySettings = serial.ToTypedMessage(wrapperspb.UInt64(workerInstanceMarker))
				}
			}
			if !found {
				t.Fatal("missing proxy")
			}
			inst, err := core.NewWithContext(context.WithValue(ctx, workerInstanceKey{}, h), withConnTracking(config))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := inst.Close(); err != nil {
					t.Error(err)
				}
			})
			if err := inst.Start(); err != nil {
				t.Fatal(err)
			}

			// A real listener at the destination detects an accidental
			// freedom/direct fallback, even when the worker has retired.
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			port := xnet.Port(listener.Addr().(*net.TCPAddr).Port)
			message := []byte("instance-bound worker")
			for _, network := range []xnet.Network{xnet.Network_TCP, xnet.Network_UDP} {
				target := xnet.TCPDestination(xnet.LocalHostIP, port)
				target.Network = network
				flow, cancel := context.WithTimeout(ctx, time.Second)
				conn, err := core.Dial(flow, inst, target)
				if err != nil {
					cancel()
					t.Fatal(err)
				}
				stop := context.AfterFunc(flow, func() { _ = conn.Close() })
				n, err := conn.Write(message)
				if err == nil && n != len(message) {
					err = io.ErrShortWrite
				}
				reply := make([]byte, len(message))
				if err == nil {
					_, err = io.ReadFull(conn, reply)
				}
				stop()
				_ = conn.Close()
				cancel()
				if err != nil || !bytes.Equal(reply, message) {
					t.Fatalf("network %v: worker echo failed: %v", network, err)
				}
			}
			if h.uplink.Value() != int64(2*len(message)) || h.downlink.Value() != int64(2*len(message)) {
				t.Fatal("instance traffic accounting mismatch")
			}

			if err := h.mux.Close(); err != nil {
				t.Fatal(err)
			}
			flow, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			conn, err := core.Dial(flow, inst, xnet.TCPDestination(xnet.LocalHostIP, port))
			if err == nil {
				stop := context.AfterFunc(flow, func() { _ = conn.Close() })
				_, err = conn.Write(message)
				if err == nil {
					n, readErr := conn.Read(make([]byte, len(message)))
					if n != 0 || readErr == nil {
						t.Error("retired generation returned data")
					}
				}
				stop()
				_ = conn.Close()
			}
			if err := listener.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if direct, err := listener.AcceptTCP(); err == nil {
				_ = direct.Close()
				t.Fatal("worker route fell back to a direct socket")
			} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				t.Fatal("listener check failed", err)
			}
		})
	}
}
