//go:build linux

package bridge

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/stats"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestWorkerOutboundInstanceBinding(t *testing.T) {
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
			config, _, err := build([]byte(strings.Replace(string(cfg("")), `"protocol": "freedom"`, `"protocol": "blackhole"`, 1)))
			if err != nil {
				t.Fatal(err)
			}
			inst, err := newWorkerCore(ctx, config, h.mux)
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
			sm := inst.GetFeature(stats.ManagerType()).(stats.Manager)
			up, down := sm.GetCounter(uplinkCounter), sm.GetCounter(downlinkCounter)
			want := int64(2 * len(message))
			// Receiving the reply may precede the writer's accounting.
			// Wait for publication, without weakening exact byte checks.
			deadline := time.Now().Add(time.Second)
			for up.Value() < want || down.Value() < want {
				if time.Now().After(deadline) {
					break
				}
				time.Sleep(time.Millisecond)
			}
			if up.Value() != want || down.Value() != want {
				t.Fatalf("instance traffic accounting: up=%d down=%d want=%d", up.Value(), down.Value(), want)
			}
			if config.Outbound[0].ProxySettings.Type != "xray.proxy.blackhole.Config" {
				t.Fatal("binding mutated the original configuration")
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

func TestWorkerOutboundInstanceRejectsImplicitSelection(t *testing.T) {
	setup(t)
	h, ctx := workerOutboundFixture(t, workerEcho)
	freedom, _, err := build(cfg(""))
	if err != nil {
		t.Fatal(err)
	}
	if inst, err := newWorkerCore(ctx, freedom, h.mux); inst != nil || !errors.Is(err, errWorkerInstance) {
		t.Fatal("ordinary proxy was silently replaced", err)
	}
	placeholder, _, err := build([]byte(strings.Replace(string(cfg("")), `"protocol": "freedom"`, `"protocol": "blackhole"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if inst, err := newWorkerCore(ctx, placeholder, nil); inst != nil || !errors.Is(err, errWorkerInstance) {
		t.Fatal("missing generation accepted", err)
	}
	placeholder.Outbound = append(placeholder.Outbound, placeholder.Outbound[0])
	if _, err := workerInstanceConfig(placeholder); !errors.Is(err, errWorkerInstance) {
		t.Fatal("duplicate proxy accepted", err)
	}
	placeholder.Outbound = placeholder.Outbound[:len(placeholder.Outbound)-1]
	_ = h.mux.Close()
	if inst, err := newWorkerCore(ctx, placeholder, h.mux); inst != nil || !errors.Is(err, errWorkerInstance) {
		t.Fatal("retired generation accepted", err)
	}
}
