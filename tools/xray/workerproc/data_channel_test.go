package workerproc

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func channelPair(t *testing.T) (*DataChannel, *DataChannel) {
	t.Helper()
	a, b := net.Pipe()
	p, e := NewDataChannel(a, ParentSide)
	if e != nil {
		t.Fatal(e)
	}
	w, e := NewDataChannel(b, WorkerSide)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = p.Close(); _ = w.Close() })
	return p, w
}
func transfer(t *testing.T, from, to *DataChannel, f Frame) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	sent := make(chan error, 1)
	go func() { sent <- from.Send(ctx, f) }()
	got, e := to.Receive(ctx)
	if e != nil || got.Kind != f.Kind || got.Flow != f.Flow || string(got.Data) != string(f.Data) {
		t.Fatalf("receive mismatch: %v", e)
	}
	if e = <-sent; e != nil {
		t.Fatal(e)
	}
}
func TestDataChannelInterleavedFlows(t *testing.T) {
	p, w := channelPair(t)
	transfer(t, p, w, flowOpen(OpenTCP, 1))
	transfer(t, p, w, flowOpen(OpenUDP, 2))
	transfer(t, w, p, Frame{Opened, 2, nil})
	transfer(t, w, p, Frame{Opened, 1, nil})
	transfer(t, p, w, Frame{TCPData, 1, []byte("synthetic")})
	transfer(t, w, p, Frame{UDPData, 2, nil})
	transfer(t, p, w, Frame{FinishTCP, 1, nil})
	transfer(t, w, p, Frame{TCPData, 1, []byte("reply")})
	transfer(t, w, p, Frame{FinishTCP, 1, nil})
	transfer(t, p, w, Frame{CloseFlow, 1, nil})
	transfer(t, w, p, Frame{CloseFlow, 1, nil})
	transfer(t, p, w, Frame{CloseFlow, 2, nil})
	transfer(t, w, p, Frame{CloseFlow, 2, nil})
	if p.table.Active() != 0 || w.table.Active() != 0 {
		t.Fatal("retained flows")
	}
}
func TestDataChannelInvalidPeerCloses(t *testing.T) {
	a, b := net.Pipe()
	p, _ := NewDataChannel(a, ParentSide)
	defer p.Close()
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go func() { _ = WriteFrame(b, Frame{Opened, 1, nil}) }()
	if _, e := p.Receive(ctx); !errors.Is(e, ErrProtocol) {
		t.Fatal(e)
	}
	select {
	case <-p.Done():
	default:
		t.Fatal("not closed")
	}
	if e := p.Send(ctx, flowOpen(OpenTCP, 1)); !errors.Is(e, ErrDataClosed) {
		t.Fatal(e)
	}
}
func TestDataChannelCancellationAndBusy(t *testing.T) {
	p, w := channelPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.Send(ctx, flowOpen(OpenTCP, 1)) }()
	limit := time.After(time.Second)
	for len(p.write) == 0 {
		select {
		case <-limit:
			t.Fatal("write not started")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	if e := p.Send(context.Background(), flowOpen(OpenTCP, 2)); !errors.Is(e, ErrDataBusy) {
		t.Fatal(e)
	}
	cancel()
	select {
	case e := <-done:
		if !errors.Is(e, context.Canceled) {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked cancellation")
	}
	if p.table.Active() != 0 {
		t.Fatal("retained state")
	}
	if _, e := w.Receive(context.Background()); e == nil {
		t.Fatal("peer did not observe closure")
	}
}
func TestDataChannelPreCancelledDoesNotRetire(t *testing.T) {
	p, w := channelPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := p.Send(ctx, flowOpen(OpenTCP, 1)); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	transfer(t, p, w, flowOpen(OpenTCP, 1))
}
