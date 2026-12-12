package bridge

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
)

// A bounded live registry independent of the optional analyzer. Only
// original destinations, never source addresses, payloads or history.
// Before any rules are installed, overflow preserves ordinary behavior
// but makes later nonempty policy activation unavailable for this core.
// Once policy is active, capacity exhaustion refuses new covered flows.
const maxServiceLive = 8192

type serviceFlow struct {
	gate *serviceAdmission
	dest xnet.Destination
	cancel context.CancelFunc
	revoked atomic.Bool
	finished atomic.Bool
	readDone atomic.Bool
	writeDone atomic.Bool
	mu sync.Mutex
	link *transport.Link
	interrupted bool
}

// Admission and policy publication share a lock. A flow is registered
// before entering the inner dispatcher, including a pending Dispatch
// that has not yet returned its pipe.
func (a *serviceAdmission) admit(ctx context.Context, dest xnet.Destination) (context.Context, *serviceFlow, error) {
	if !a.covered(ctx) { return ctx, nil, nil }
	a.mu.Lock()
	p := a.policy.Load()
	if a.closed || p.blocksDestination(a.scope, dest) {
		a.mu.Unlock()
		return ctx, nil, errServiceAdmission
	}
	if len(a.live) >= maxServiceLive {
		if p != nil && len(p.rules) > 0 {
			a.mu.Unlock()
			return ctx, nil, errServiceAdmission
		}
		a.overflow = true
		a.mu.Unlock()
		return ctx, nil, nil
	}
	ctx, cancel := context.WithCancel(ctx)
	f := &serviceFlow{gate: a, dest: dest, cancel: cancel}
	if a.live == nil { a.live = make(map[*serviceFlow]struct{}) }
	a.live[f] = struct{}{}
	a.mu.Unlock()
	context.AfterFunc(ctx, func() {
		if !f.finished.Load() { f.abort() }
	})
	return ctx, f, nil
}

// Attach can race revocation before the inner Dispatch returns a link.
// In that case the late pipe is interrupted before being exposed.
func (f *serviceFlow) attach(link *transport.Link) bool {
	f.mu.Lock()
	f.link = link
	f.mu.Unlock()
	if f.revoked.Load() || f.finished.Load() {
		f.interrupt()
		return false
	}
	return true
}

func (f *serviceFlow) interrupt() {
	f.mu.Lock()
	link := f.link
	if link == nil || f.interrupted {
		f.mu.Unlock()
		return
	}
	f.interrupted = true
	f.mu.Unlock()
	common.Interrupt(link.Reader)
	common.Interrupt(link.Writer)
}

func (f *serviceFlow) abort() {
	f.revoked.Store(true)
	f.cancel()
	f.interrupt()
	f.finish()
}

func (f *serviceFlow) finish() {
	if !f.finished.CompareAndSwap(false, true) { return }
	f.gate.mu.Lock()
	delete(f.gate.live, f)
	f.gate.mu.Unlock()
	f.cancel()
}

func (f *serviceFlow) readEnded() {
	f.readDone.Store(true)
	if f.writeDone.Load() { f.finish() }
}

func (f *serviceFlow) writeEnded() {
	f.writeDone.Store(true)
	if f.readDone.Load() { f.finish() }
}

func (a *serviceAdmission) close() {
	a.mu.Lock()
	a.closed = true
	live := make([]*serviceFlow, 0, len(a.live))
	for f := range a.live {
		f.revoked.Store(true)
		live = append(live, f)
	}
	a.mu.Unlock()
	for _, f := range live { f.abort() }
}

// The pipe guards also reject a buffer returned concurrently with
// revocation. Bytes already handed to an outbound cannot be recalled.
func (f *serviceFlow) wrap(link *transport.Link) *transport.Link {
	return &transport.Link{
		Reader: &serviceFlowReader{Reader: link.Reader, flow: f},
		Writer: &serviceFlowWriter{Writer: link.Writer, flow: f},
	}
}

type serviceFlowReader struct {
	buf.Reader
	flow *serviceFlow
}

func (r *serviceFlowReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.flow.revoked.Load() { return nil, errServiceAdmission }
	mb, err := r.Reader.ReadMultiBuffer()
	return r.after(mb, err)
}

func (r *serviceFlowReader) ReadMultiBufferTimeout(d time.Duration) (buf.MultiBuffer, error) {
	if r.flow.revoked.Load() { return nil, errServiceAdmission }
	reader, ok := r.Reader.(buf.TimeoutReader)
	if !ok { return r.ReadMultiBuffer() }
	mb, err := reader.ReadMultiBufferTimeout(d)
	return r.after(mb, err)
}

func (r *serviceFlowReader) after(mb buf.MultiBuffer, err error) (buf.MultiBuffer, error) {
	if r.flow.revoked.Load() {
		buf.ReleaseMulti(mb)
		return nil, errServiceAdmission
	}
	if err != nil && err != buf.ErrReadTimeout { r.flow.readEnded() }
	return mb, err
}

func (r *serviceFlowReader) Close() error {
	err := common.Close(r.Reader)
	r.flow.readEnded()
	return err
}

func (r *serviceFlowReader) Interrupt() { r.flow.abort() }

type serviceFlowWriter struct {
	buf.Writer
	flow *serviceFlow
}

func (w *serviceFlowWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if w.flow.revoked.Load() {
		buf.ReleaseMulti(mb)
		return errServiceAdmission
	}
	err := w.Writer.WriteMultiBuffer(mb)
	if err != nil { w.flow.writeEnded() }
	if w.flow.revoked.Load() { return errServiceAdmission }
	return err
}

func (w *serviceFlowWriter) Close() error {
	err := common.Close(w.Writer)
	w.flow.writeEnded()
	return err
}

func (w *serviceFlowWriter) Interrupt() { w.flow.abort() }
