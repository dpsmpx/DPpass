//go:build linux

package bridge

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
)

func TestServiceAdmissionWorkerOutbound(t *testing.T) {
	setup(t)
	h, ctx := workerOutboundFixture(t, workerEcho)
	config, tun, err := build([]byte(strings.Replace(string(cfg(tunIn)), `"protocol": "freedom"`, `"protocol": "blackhole"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	scope := serviceAdmissionScope(config, tun, true)
	if scope != "tun" {
		t.Fatal("missing worker TUN scope")
	}
	// Feed tagged dispatches directly into the real worker core on hosts
	// without a kernel TUN. Only the OS-facing listener is omitted.
	config.Inbound = nil
	inst, err := newWorkerCore(ctx, config, h.mux)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := inst.Close(); err != nil {
			t.Error(err)
		}
	})
	life, retire := context.WithCancel(ctx)
	defer retire()
	worker := &workerCoreCompanion{worker: &workerLifecycleFixture{mux: h.mux, life: life}, lifetime: life}
	update := func(raw string) error { return updateServiceAdmission(inst, worker, []byte(raw)) }
	if update("v1\t0\t1\ttun") == nil {
		t.Fatal("worker without initial policy accepted update")
	}
	const block = "\n-\t127.0.0.1/32\ttcp,udp\t443"
	if err := installInitialAdmission(inst, scope, []byte("v1\t0\t1\ttun"+block)); err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	dispatcher := inst.GetFeature(routing.DispatcherType()).(routing.Dispatcher)
	destinations := []xnet.Destination{xnet.TCPDestination(xnet.LocalHostIP, 443), xnet.UDPDestination(xnet.LocalHostIP, 443)}
	denied := func() {
		t.Helper()
		for _, dest := range destinations {
			if link, err := dispatcher.Dispatch(serviceContext("tun-in"), dest); link != nil || !errors.Is(err, errServiceAdmission) {
				t.Fatalf("worker dispatch not blocked: %v %v", dest, err)
			}
		}
	}
	denied()
	for _, raw := range []string{"v1\t0\t2\ttun", "v1\t1\t2\tlocal", "v1\t1\t2\ttun\nf:example.org\t-\t-\t-"} {
		if update(raw) == nil {
			t.Fatal("invalid update accepted")
		}
		denied()
	}
	if err := update("v1\t1\t2\ttun"); err != nil {
		t.Fatal(err)
	}
	for _, dest := range destinations {
		flow, cancel := context.WithTimeout(serviceContext("tun-in"), 2*time.Second)
		conn, err := core.Dial(flow, inst, dest)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		stop := context.AfterFunc(flow, func() { _ = conn.Close() })
		want := []byte("allowed through worker")
		got := make([]byte, len(want))
		if _, err = conn.Write(want); err == nil {
			_, err = io.ReadFull(conn, got)
		}
		stop()
		_ = conn.Close()
		cancel()
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("worker echo %v: %v", dest, err)
		}
	}
	if err := update("v1\t2\t3\ttun" + block); err != nil {
		t.Fatal(err)
	}
	denied()
	retire()
	if update("v1\t3\t4\ttun") == nil {
		t.Fatal("retired worker accepted update")
	}
	denied()
}
