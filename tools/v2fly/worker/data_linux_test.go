//go:build linux

package main

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/v2fly/v2ray-core/v5/common"
	"github.com/v2fly/v2ray-core/v5/common/buf"
	"github.com/v2fly/v2ray-core/v5/dppass-workerproc"
	"github.com/v2fly/v2ray-core/v5/transport"
	"github.com/v2fly/v2ray-core/v5/transport/pipe"
)

func TestRelayLinkTCPAndUDP(t *testing.T) {
	a, b := net.Pipe()
	parent, err := workerproc.NewDataChannel(a, workerproc.ParentSide)
	if err != nil { t.Fatal(err) }
	defer parent.Close()
	worker, err := workerproc.NewDataChannel(b, workerproc.WorkerSide)
	if err != nil { t.Fatal(err) }
	defer worker.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- workerproc.ServeWorkerData(ctx, worker, func(flow *workerproc.WorkerFlow) {
			upR, upW := pipe.New(pipe.WithSizeLimit(64 * 1024))
			downR, downW := pipe.New(pipe.WithSizeLimit(64 * 1024))
			echoDone := make(chan struct{})
			go func() {
				defer close(echoDone)
				defer common.Close(downW)
				for {
					mb, err := upR.ReadMultiBuffer()
					if err != nil { return }
					if flow.Kind() == workerproc.OpenUDP {
						// Invalid network datagrams must not hide a valid
						// sibling in the same read or terminate the flow.
						large := buf.New()
						large.Extend(candidateUDPMax + 1)
						mb = append(buf.MultiBuffer{buf.New(), large}, mb...)
					}
					if downW.WriteMultiBuffer(mb) != nil { return }
				}
			}()
			relayLink(flow, &transport.Link{Reader: downR, Writer: upW})
			_ = common.Interrupt(upR)
			_ = common.Interrupt(downW)
			<-echoDone
		})
	}()
	send := func(kind workerproc.FrameKind, id uint32, data []byte) {
		t.Helper()
		if err := parent.Send(ctx, workerproc.Frame{Kind:kind, Flow:id, Data:data}); err != nil { t.Fatal(err) }
	}
	receive := func(kind workerproc.FrameKind, id uint32) []byte {
		t.Helper()
		f, err := parent.Receive(ctx)
		if err != nil || f.Kind != kind || f.Flow != id {
			t.Fatalf("frame kind=%d flow=%d err=%v, expected %d/%d", f.Kind, f.Flow, err, kind, id)
		}
		return f.Data
	}
	addr := []byte{192,0,2,1,0,53}
	send(workerproc.OpenTCP,1,addr)
	receive(workerproc.Opened,1)
	send(workerproc.TCPData,1,[]byte("synthetic"))
	if string(receive(workerproc.TCPData,1)) != "synthetic" { t.Fatal("TCP payload") }
	send(workerproc.FinishTCP,1,nil)
	receive(workerproc.FinishTCP,1)
	receive(workerproc.CloseFlow,1)
	send(workerproc.CloseFlow,1,nil)

	send(workerproc.OpenUDP,2,addr)
	receive(workerproc.Opened,2)
	send(workerproc.UDPData,2,make([]byte,1200))
	if len(receive(workerproc.UDPData,2)) != 1200 { t.Fatal("UDP payload") }
	send(workerproc.UDPData,2,nil)
	receive(workerproc.CloseFlow,2)
	send(workerproc.CloseFlow,2,nil)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second): t.Fatal("worker relay did not stop")
	}
}

func TestDataWorkerDeniesUnprotectedEndpoint(t *testing.T) {
	exe := os.Getenv("DPPASS_V2FLY_WORKER")
	if exe == "" { t.Fatal("candidate binary not provided") }
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP:net.IPv4(127,0,0,1)})
	if err != nil { t.Fatal(err) }
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	config := strings.Replace(fixture,"192.0.2.1","127.0.0.1",1)
	config = strings.Replace(config,"\"port\":443","\"port\":"+strconv.Itoa(port),1)
	s, err := workerproc.New(exe,[]string{"--data"})
	if err != nil { t.Fatal(err) }
	t.Cleanup(func(){ _ = s.Stop(context.Background()) })
	ctx,cancel := context.WithTimeout(context.Background(),8*time.Second)
	defer cancel()
	calls := make(chan struct{},1)
	c,err := s.StartProtectedData(ctx,[]byte(config),func(int)bool{
		select { case calls <- struct{}{}: default: }
		return false
	})
	if err != nil { t.Fatal(err) }
	// The protection broker kills the exact worker on denial. OPENED is
	// admission only; it may race with process exit, so do not require it.
	_ = c.Send(ctx,workerproc.Frame{Kind:workerproc.OpenTCP,Flow:1,Data:[]byte{192,0,2,1,0,53}})
	select {
	case <-calls:
	case <-ctx.Done(): t.Fatal("real core did not request protection")
	}
	_ = listener.SetDeadline(time.Now().Add(150*time.Millisecond))
	if conn,err := listener.Accept(); err == nil {
		_ = conn.Close()
		t.Fatal("external connection escaped protection")
	}
	if err := s.Stop(context.Background()); err != nil { t.Fatal(err) }
}
