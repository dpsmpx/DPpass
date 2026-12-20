package workerproc

import "testing"

// Opening a second flow acts as a barrier on the ordered IPC channel.
// This exercises both directions without sleeps or unbounded buffering.
func TestUDPOverflowDropsOnlyExcessDatagrams(t *testing.T) {
	read := make(chan struct{})
	sent := make(chan struct{})
	echoed := make(chan struct{})
	m, ctx := muxFixture(t, func(f *WorkerFlow) {
		if f.Accept() != nil {
			return
		}
		if f.id != 1 {
			<-f.Context().Done()
			return
		}
		select {
		case <-read:
		case <-f.Context().Done():
			return
		}
		for i := 1; i <= workerQueueFrames; i++ {
			frame, err := f.Receive()
			if err != nil || len(frame.Data) != 1 || frame.Data[0] != byte(i) {
				t.Error("worker lost a queued datagram", i, err)
				return
			}
		}
		for i := 1; i <= parentQueueFrames+1; i++ {
			if err := f.Send(UDPData, []byte{byte(i)}); err != nil {
				t.Error(err)
				return
			}
		}
		close(sent)
		frame, err := f.Receive()
		if err != nil || f.Send(UDPData, frame.Data) != nil {
			t.Error("could not echo after UDP overflow")
			return
		}
		close(echoed)
		<-f.Context().Done()
	})
	open := func() *ParentFlow {
		t.Helper()
		f, err := m.Open(ctx, OpenUDP, parentFixtureAddr)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	f := open()
	defer f.Close()
	for i := 1; i <= workerQueueFrames+1; i++ {
		if err := f.Send(ctx, UDPData, []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	firstBarrier := open()
	defer firstBarrier.Close()
	close(read)
	select {
	case <-sent:
	case <-f.Done():
		t.Fatal("overflow closed the association")
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	secondBarrier := open()
	defer secondBarrier.Close()
	receive := func(want byte) {
		t.Helper()
		frame, err := f.Receive(ctx)
		if err != nil || frame.Kind != UDPData || len(frame.Data) != 1 || frame.Data[0] != want {
			t.Fatal("unexpected response after burst", want, err)
		}
	}
	for i := 1; i <= parentQueueFrames; i++ {
		receive(byte(i))
	}
	if err := f.Send(ctx, UDPData, []byte{99}); err != nil {
		t.Fatal(err)
	}
	receive(99)
	// Reading the reply can precede completion of the worker write.
	// Keep the channel alive until both sides acknowledge the transfer.
	select {
	case <-echoed:
	case <-f.Done():
		t.Fatal("association closed before echo completed")
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
