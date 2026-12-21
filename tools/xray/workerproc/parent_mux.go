package workerproc

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"
)

var ErrFlowLimit = errors.New("worker: flow limit reached")
var ErrFlowRejected = errors.New("worker: flow not admitted")

const parentQueueFrames = 2
const parentOpenLimit = 10 * time.Second
const parentCloseLimit = 5 * time.Second

// ParentMux exclusively owns a parent-side data channel. Do not mix
// direct Send/Receive calls with this API. Context owns the generation.
type ParentMux struct {
	ctx context.Context
	cancel context.CancelFunc
	channel *DataChannel
	writer chan struct{}
	mu sync.Mutex
	flows map[uint32]*ParentFlow
	last uint32
	stopped bool
	done chan struct{}
	wg sync.WaitGroup
	openLimit, closeLimit time.Duration
}

type ParentFlow struct {
	m *ParentMux
	id uint32
	kind FrameKind
	in chan Frame
	openDone, closing, discardDone, done chan struct{}

	// Protected by m.mu. Only the reader closes in on remote terminal.
	openNotified, accepted, remote, closeRequested, closeSent, discard, fin bool
	timer *time.Timer
}

func NewParentMux(ctx context.Context, channel *DataChannel) (*ParentMux,error) {
	return newParentMux(ctx,channel,parentOpenLimit,parentCloseLimit)
}

func newParentMux(ctx context.Context, channel *DataChannel, openLimit,closeLimit time.Duration) (*ParentMux,error) {
	if ctx == nil || channel == nil || channel.side != ParentSide || openLimit<=0 || closeLimit<=0 {
		return nil,ErrProtocol
	}
	ctx,cancel := context.WithCancel(ctx)
	m:= &ParentMux{ctx:ctx,cancel:cancel,channel:channel,writer:make(chan struct{},1),
		flows:make(map[uint32]*ParentFlow),done:make(chan struct{}),openLimit:openLimit,closeLimit:closeLimit}
	go m.readLoop()
	return m,nil
}

func (m *ParentMux) Done() <-chan struct{} { return m.done }
func (m *ParentMux) Close() error {
	m.cancel()
	_ = m.channel.Close()
	<-m.done
	return nil
}
func (m *ParentMux) enter(ctx context.Context) error {
	select {
	case <-ctx.Done(): return ctx.Err()
	case <-m.ctx.Done(): return ErrDataClosed
	case <-m.channel.Done(): return ErrDataClosed
	case m.writer <- struct{}{}:
	}
	if err:=ctx.Err(); err!=nil { <-m.writer; return err }
	if m.ctx.Err()!=nil { <-m.writer; return ErrDataClosed }
	return nil
}
func (m *ParentMux) leave(){ <-m.writer }

func (f *ParentFlow) ID() uint32 { return f.id }
func (f *ParentFlow) Done() <-chan struct{} { return f.done }

// Closed reports local cancellation or a retired generation, not remote FIN.
func (f *ParentFlow) Closed() bool {
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	return f.discard || f.m.stopped || f.m.ctx.Err()!=nil
}

func (m *ParentMux) Open(ctx context.Context, kind FrameKind, endpoint netip.AddrPort) (*ParentFlow,error) {
	ctx,cancel:=context.WithTimeout(ctx,m.openLimit)
	defer cancel()
	// Validate before consuming an ID or writing to the channel.
	if _,err:=OpenFrame(kind,1,endpoint); err!=nil { return nil,err }
	if err:=m.enter(ctx); err!=nil { return nil,err }
	m.mu.Lock()
	if m.stopped || m.ctx.Err()!=nil {
		m.mu.Unlock(); m.leave(); return nil,ErrDataClosed
	}
	if len(m.flows)>=MaxActiveFlows || m.last==^uint32(0) {
		m.mu.Unlock(); m.leave(); return nil,ErrFlowLimit
	}
	m.last++
	f:= &ParentFlow{m:m,id:m.last,kind:kind,in:make(chan Frame,parentQueueFrames),
		openDone:make(chan struct{}),closing:make(chan struct{}),discardDone:make(chan struct{}),done:make(chan struct{})}
	m.flows[f.id]=f
	m.wg.Add(1)
	go f.closeLoop()
	m.mu.Unlock()
	frame,_:=OpenFrame(kind,f.id,endpoint)
	err:=m.channel.Send(m.ctx,frame)
	m.leave()
	if err!=nil { _=m.channel.Close(); return nil,err }
	select {
	case <-ctx.Done(): _=f.Close(); return nil,ctx.Err()
	case <-m.ctx.Done(): return nil,ErrDataClosed
	case <-f.openDone:
	}
	m.mu.Lock()
	accepted:=f.accepted && !f.discard && !m.stopped
	m.mu.Unlock()
	if err:=ctx.Err(); err!=nil { _=f.Close(); return nil,err }
	if !accepted { _=f.Close(); return nil,ErrFlowRejected }
	return f,nil
}

func (f *ParentFlow) notifyLocked() {
	if !f.openNotified { f.openNotified=true; close(f.openDone) }
}

func (f *ParentFlow) discardLocked() {
	if !f.discard { f.discard=true; close(f.discardDone) }
	for {
		select {
		case frame,ok:=<-f.in:
			if !ok { return }
			clear(frame.Data)
		default: return
		}
	}
}

func (f *ParentFlow) requestCloseLocked() {
	m:=f.m
	if f.closeRequested || m.flows[f.id]!=f { return }
	f.closeRequested=true
	close(f.closing)
	f.timer=time.AfterFunc(m.closeLimit,func(){
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.flows[f.id]==f { _=m.channel.Close() }
	})
}

// Close is idempotent and asynchronous with respect to the wire handshake.
// Done closes after both sides retire this flow or the generation ends.
func (f *ParentFlow) Close() error {
	m:=f.m
	m.mu.Lock()
	defer m.mu.Unlock()
	f.discardLocked()
	f.requestCloseLocked()
	return nil
}

func (m *ParentMux) retireLocked(f *ParentFlow) {
	if m.flows[f.id]!=f { return }
	delete(m.flows,f.id)
	if f.timer!=nil { f.timer.Stop() }
	close(f.done)
}

func (f *ParentFlow) closeLoop() {
	m:=f.m
	defer m.wg.Done()
	select {
	case <-m.ctx.Done(): return
	case <-f.closing:
	}
	if err:=m.enter(m.ctx); err!=nil { return }
	defer m.leave()
	if err:=m.channel.Send(m.ctx,Frame{Kind:CloseFlow,Flow:f.id}); err!=nil {
		_=m.channel.Close()
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	f.closeSent=true
	if f.remote { m.retireLocked(f) }
}

func (m *ParentMux) deliver(frame Frame) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	f:=m.flows[frame.Flow]
	if f==nil { clear(frame.Data); return ErrProtocol }
	switch frame.Kind {
	case Opened:
		f.accepted=true
		f.notifyLocked()
	case Failed,CloseFlow:
		f.remote=true
		f.notifyLocked()
		close(f.in)
		f.requestCloseLocked()
		if f.closeSent { m.retireLocked(f) }
	case TCPData,UDPData,FinishTCP:
		if f.discard { clear(frame.Data); return nil }
		select {
		case f.in<-frame:
		default:
			clear(frame.Data)
			// A UDP datagram is self-contained. Drop only the excess
			// datagram; reliable streams must still fail on a gap.
			if frame.Kind == UDPData { return nil }
			f.discardLocked()
			f.requestCloseLocked()
		}
	default: clear(frame.Data); return ErrProtocol
	}
	return nil
}

func (m *ParentMux) readLoop() {
	defer func(){
		m.cancel()
		_=m.channel.Close()
		m.mu.Lock()
		m.stopped=true
		for _,f:=range m.flows {
			f.discardLocked()
			f.notifyLocked()
			if !f.remote { close(f.in); f.remote=true }
			m.retireLocked(f)
		}
		m.mu.Unlock()
		m.wg.Wait()
		close(m.done)
	}()
	for {
		frame,err:=m.channel.Receive(m.ctx)
		if err!=nil || m.deliver(frame)!=nil { return }
	}
}

// Send serializes writes with other flows and their CLOSE frames. Context
// bounds admission to the writer, not a frame already committed to I/O.
func (f *ParentFlow) Send(ctx context.Context,kind FrameKind,data []byte) error {
	frame:=Frame{Kind:kind,Flow:f.id,Data:data}
	if !validFrame(frame) ||
		(f.kind==OpenTCP && kind!=TCPData && kind!=FinishTCP) ||
		(f.kind==OpenUDP && kind!=UDPData) { return ErrProtocol }
	m:=f.m
	if err:=m.enter(ctx); err!=nil { return err }
	defer m.leave()
	m.mu.Lock()
	if m.stopped || !f.accepted || f.closeRequested || f.remote || f.discard || f.fin {
		m.mu.Unlock(); return ErrDataClosed
	}
	if kind==FinishTCP { f.fin=true }
	m.mu.Unlock()
	return m.channel.Send(m.ctx,frame)
}

// Receive has one consumer per flow. Remote terminal retains previously
// queued data; local cancellation discards it. FIN is explicit, never
// inferred from CLOSE. Caller owns the returned payload.
func (f *ParentFlow) Receive(ctx context.Context) (Frame,error) {
	if err:=ctx.Err(); err!=nil { return Frame{},err }
	select {
	case <-ctx.Done(): return Frame{},ctx.Err()
	case <-f.m.ctx.Done(): return Frame{},ErrDataClosed
	case <-f.discardDone: return Frame{},ErrDataClosed
	case frame,ok:=<-f.in:
		if !ok { return Frame{},ErrDataClosed }
		f.m.mu.Lock()
		discard:=f.discard
		f.m.mu.Unlock()
		if discard { clear(frame.Data); return Frame{},ErrDataClosed }
		return frame,nil
	}
}
