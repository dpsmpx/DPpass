package workerproc

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

const workerQueueFrames = 2
const workerOpenLimit = 10 * time.Second
const workerCloseLimit = 5 * time.Second

// WorkerHandler owns a single flow. It must honor Context cancellation
// and join its own I/O before returning. It must not retain incoming data
// indefinitely. Accept is called once; Send calls for this flow are serial.
// Receive has one consumer and may run concurrently with Send.
type WorkerHandler func(*WorkerFlow)

type workerDispatcher struct {
	ctx context.Context
	channel *DataChannel
	handler WorkerHandler
	writer chan struct{}
	mu sync.Mutex
	flows map[uint32]*WorkerFlow
	wg sync.WaitGroup
	openLimit, closeLimit time.Duration
}

type WorkerFlow struct {
	d *workerDispatcher
	id uint32
	kind FrameKind
	endpoint netip.AddrPort
	ctx context.Context
	cancel context.CancelFunc
	in chan Frame

	// These fields are guarded by d.mu.
	accepted, finishing, finished, peerClosed bool
	openTimer, closeTimer *time.Timer
}

func (f *WorkerFlow) Context() context.Context { return f.ctx }
func (f *WorkerFlow) Kind() FrameKind { return f.kind }
func (f *WorkerFlow) Endpoint() netip.AddrPort { return f.endpoint }

// Abort cancels both directions of this flow. The handler still owns the
// final frame and must join its I/O before returning.
func (f *WorkerFlow) Abort() {
	d := f.d
	d.mu.Lock()
	defer d.mu.Unlock()
	f.cancel()
	if d.flows[f.id] == f {
		d.armCloseLocked(f)
	}
}

// ServeWorkerData owns one worker-side generation. All backend I/O belongs
// to the trusted handler; this dispatcher never opens a network socket.
func ServeWorkerData(ctx context.Context, channel *DataChannel, handler WorkerHandler) error {
	return serveWorkerData(ctx, channel, handler, workerOpenLimit, workerCloseLimit)
}

func serveWorkerData(ctx context.Context, channel *DataChannel, handler WorkerHandler, openLimit, closeLimit time.Duration) error {
	if channel == nil || channel.side != WorkerSide || handler == nil || openLimit <= 0 || closeLimit <= 0 {
		return ErrProtocol
	}
	ctx, cancel := context.WithCancel(ctx)
	d := &workerDispatcher{ctx:ctx, channel:channel, handler:handler, writer:make(chan struct{},1),
		flows:make(map[uint32]*WorkerFlow), openLimit:openLimit, closeLimit:closeLimit}
	defer func() {
		cancel()
		_ = channel.Close()
		d.mu.Lock()
		for _, f := range d.flows {
			f.cancel()
			d.retireLocked(f)
		}
		d.mu.Unlock()
		d.wg.Wait()
	}()
	for {
		frame, err := channel.Receive(ctx)
		if err != nil {
			return err
		}
		if err := d.deliver(frame); err != nil {
			return err
		}
	}
}

// A generation-scoped context is used for writes: cancelling one flow
// must not interrupt a partially written frame belonging to another.
func (d *workerDispatcher) send(frame Frame) error {
	select {
	case <-d.ctx.Done():
		return d.ctx.Err()
	case <-d.channel.Done():
		return ErrDataClosed
	case d.writer <- struct{}{}:
	}
	defer func(){ <-d.writer }()
	return d.channel.Send(d.ctx, frame)
}

func (d *workerDispatcher) retireLocked(f *WorkerFlow) {
	if f.openTimer != nil { f.openTimer.Stop() }
	if f.closeTimer != nil { f.closeTimer.Stop() }
	delete(d.flows, f.id)
	for {
		select {
		case frame := <-f.in:
			clear(frame.Data)
		default:
			return
		}
	}
}

func (d *workerDispatcher) armCloseLocked(f *WorkerFlow) {
	if f.closeTimer != nil { return }
	f.closeTimer = time.AfterFunc(d.closeLimit, func(){
		d.mu.Lock()
		active := d.flows[f.id] == f
		d.mu.Unlock()
		if active { _ = d.channel.Close() }
	})
}

func (d *workerDispatcher) deliver(frame Frame) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if frame.Kind == OpenTCP || frame.Kind == OpenUDP {
		endpoint, err := frame.Endpoint()
		clear(frame.Data)
		if err != nil || len(d.flows) >= MaxActiveFlows || d.flows[frame.Flow] != nil {
			return ErrProtocol
		}
		ctx, cancel := context.WithCancel(d.ctx)
		f := &WorkerFlow{d:d,id:frame.Flow,kind:frame.Kind,endpoint:endpoint,ctx:ctx,cancel:cancel,in:make(chan Frame,workerQueueFrames)}
		d.flows[f.id] = f
		f.openTimer = time.AfterFunc(d.openLimit, func(){
			d.mu.Lock()
			defer d.mu.Unlock()
			if d.flows[f.id] == f && !f.accepted && !f.finishing {
				f.cancel()
				d.armCloseLocked(f)
			}
		})
		d.wg.Add(1)
		go func(){
			defer d.wg.Done()
			defer f.complete()
			d.handler(f)
		}()
		return nil
	}
	f := d.flows[frame.Flow]
	if f == nil {
		clear(frame.Data)
		return ErrProtocol
	}
	if frame.Kind == CloseFlow {
		f.peerClosed = true
		f.cancel()
		if f.finished { d.retireLocked(f) } else { d.armCloseLocked(f) }
		return nil
	}
	if f.finishing || f.ctx.Err() != nil {
		clear(frame.Data)
		return nil
	}
	// The channel's FlowTable already checked state and frame kind.
	select {
	case f.in <- frame:
	default:
		clear(frame.Data)
		// Keep the admitted UDP association alive across a burst.
		// Stream data and FIN remain lossless or terminate the flow.
		if frame.Kind == UDPData { return nil }
		f.cancel()
		d.armCloseLocked(f)
	}
	return nil
}

// Accept acknowledges that the handler has admitted the flow, not that
// the remote endpoint has responded. The backend defines its own health check.
func (f *WorkerFlow) Accept() error {
	d := f.d
	d.mu.Lock()
	if f.accepted || f.finishing || f.ctx.Err() != nil {
		d.mu.Unlock()
		return ErrProtocol
	}
	d.mu.Unlock()
	if err := d.send(Frame{Kind:Opened,Flow:f.id}); err != nil { return err }
	d.mu.Lock()
	f.accepted = true
	if f.openTimer != nil { f.openTimer.Stop() }
	d.mu.Unlock()
	return nil
}

func (f *WorkerFlow) ready() bool {
	f.d.mu.Lock()
	defer f.d.mu.Unlock()
	return f.accepted && !f.finishing && f.ctx.Err() == nil
}

func (f *WorkerFlow) Receive() (Frame,error) {
	if !f.ready() { return Frame{},ErrDataClosed }
	select {
	case <-f.ctx.Done():
		return Frame{},f.ctx.Err()
	case frame := <-f.in:
		if f.ctx.Err() != nil { clear(frame.Data); return Frame{},f.ctx.Err() }
		return frame,nil
	}
}

func (f *WorkerFlow) Send(kind FrameKind, data []byte) error {
	if !f.ready() { return ErrDataClosed }
	if (f.kind == OpenTCP && kind != TCPData && kind != FinishTCP) ||
		(f.kind == OpenUDP && kind != UDPData) {
		return ErrProtocol
	}
	frame := Frame{Kind:kind,Flow:f.id,Data:data}
	if !validFrame(frame) { return ErrProtocol }
	return f.d.send(frame)
}

// Completion owns the final worker frame. A crossed parent CLOSE is legal;
// a Failed response also closes the worker's direction before admission.
func (f *WorkerFlow) complete() {
	d := f.d
	d.mu.Lock()
	f.finishing = true
	f.cancel()
	if f.openTimer != nil { f.openTimer.Stop() }
	kind := Failed
	if f.accepted { kind = CloseFlow }
	d.mu.Unlock()
	if err := d.send(Frame{Kind:kind,Flow:f.id}); err != nil {
		_ = d.channel.Close()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	f.finished = true
	if d.flows[f.id] != f { return }
	if f.peerClosed { d.retireLocked(f) } else { d.armCloseLocked(f) }
}
