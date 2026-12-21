//go:build linux || windows

package bridge

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type workerTestCounter struct{ n atomic.Int64 }
func(c *workerTestCounter) Value()int64 { return c.n.Load() }
func(c *workerTestCounter) Set(n int64)int64 { return c.n.Swap(n) }
func(c *workerTestCounter) Add(n int64)int64 { return c.n.Add(n)-n }

func workerOutboundFixture(t *testing.T, handler workerproc.WorkerHandler)(*workerOutbound,context.Context) {
	t.Helper()
	return workerOutboundFixtureFor(t, handler, 4*time.Second)
}

func workerOutboundFixtureFor(t *testing.T, handler workerproc.WorkerHandler, lifetime time.Duration) (*workerOutbound, context.Context) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), lifetime)
	a,b:=net.Pipe()
	parent,err:=workerproc.NewDataChannel(a,workerproc.ParentSide)
	if err!=nil { t.Fatal(err) }
	worker,err:=workerproc.NewDataChannel(b,workerproc.WorkerSide)
	if err!=nil { t.Fatal(err) }
	mux,err:=workerproc.NewParentMux(ctx,parent)
	if err!=nil { t.Fatal(err) }
	done:=make(chan error,1)
	go func(){ done<-workerproc.ServeWorkerData(ctx,worker,handler) }()
	t.Cleanup(func(){
		cancel()
		_=mux.Close()
		select { case <-done: case <-time.After(time.Second): t.Error("worker not stopped") }
	})
	return &workerOutbound{mux:mux,uplink:&workerTestCounter{},downlink:&workerTestCounter{}},ctx
}

func workerEcho(f *workerproc.WorkerFlow){
	if f.Accept()!=nil { return }
	for {
		frame,err:=f.Receive()
		if err!=nil { return }
		err=f.Send(frame.Kind,frame.Data)
		clear(frame.Data)
		if err!=nil || frame.Kind==workerproc.FinishTCP { return }
	}
}

func workerTestLink(ctx context.Context,h *workerOutbound,target xnet.Destination)(*pipe.Writer,*pipe.Reader,<-chan error){
	inR,inW:=pipe.New(pipe.WithSizeLimit(64*1024))
	outR,outW:=pipe.New(pipe.WithSizeLimit(64*1024))
	ctx=session.ContextWithOutbounds(ctx,[]*session.Outbound{{Target:target}})
	done:=make(chan error,1)
	go func(){ done<-h.Process(ctx,&transport.Link{Reader:inR,Writer:outW},nil) }()
	return inW,outR,done
}

func workerAwait(t *testing.T,ctx context.Context,done <-chan error)error{
	t.Helper()
	select { case err:=<-done: return err; case <-ctx.Done(): t.Fatal("outbound stuck",ctx.Err()); return ctx.Err() }
}

func TestWorkerOutboundTCPAndUDP(t *testing.T){
	h,ctx:=workerOutboundFixture(t,workerEcho)
	for _,network:=range []xnet.Network{xnet.Network_TCP,xnet.Network_UDP}{
		target:=xnet.TCPDestination(xnet.LocalHostIP,53)
		target.Network=network
		flowCtx,cancel:=context.WithCancel(ctx)
		w,r,done:=workerTestLink(flowCtx,h,target)
		stop:=context.AfterFunc(flowCtx,func(){ w.Interrupt(); r.Interrupt() })
		data:=bytes.Repeat([]byte{7},1200)
		b:=buf.New()
		copy(b.Extend(int32(len(data))),data)
		if network==xnet.Network_UDP { b.UDP=&target }
		if err:=w.WriteMultiBuffer(buf.MultiBuffer{b}); err!=nil { t.Fatal(err) }
		mb,err:=r.ReadMultiBuffer()
		if err!=nil { t.Fatal(err) }
		if len(mb)!=1 || !bytes.Equal(mb[0].Bytes(),data) { t.Fatal("echo mismatch") }
		if network==xnet.Network_UDP && (mb[0].UDP==nil || *mb[0].UDP!=target) { t.Fatal("UDP source mismatch") }
		buf.ReleaseMulti(mb)
		if network==xnet.Network_TCP {
			_=w.Close()
			mb,err=r.ReadMultiBuffer()
			buf.ReleaseMulti(mb)
			if !errors.Is(err,io.EOF) { t.Fatal("missing TCP EOF",err) }
			if err:=workerAwait(t,ctx,done); err!=nil { t.Fatal(err) }
		} else {
			cancel()
			if err:=workerAwait(t,ctx,done); err==nil { t.Fatal("cancelled UDP succeeded") }
		}
		cancel()
		stop()
	}
	if h.uplink.Value()!=2400 || h.downlink.Value()!=2400 { t.Fatal("traffic accounting mismatch") }
}

func TestWorkerOutboundRejectsDestination(t *testing.T){
	var calls atomic.Int32
	h,ctx:=workerOutboundFixture(t,func(f *workerproc.WorkerFlow){ calls.Add(1); workerEcho(f) })
	for _,target:=range []xnet.Destination{
		xnet.TCPDestination(xnet.DomainAddress("example.test"),443),
		xnet.TCPDestination(xnet.AnyIP,443),
		xnet.TCPDestination(xnet.LocalHostIP,0),
	}{
		w,r,done:=workerTestLink(ctx,h,target)
		if err:=workerAwait(t,ctx,done); !errors.Is(err,errWorkerTarget) { t.Fatal("invalid destination admitted",err) }
		w.Interrupt(); r.Interrupt()
	}
	if calls.Load()!=0 { t.Fatal("invalid target reached worker") }
	target:=xnet.UDPDestination(xnet.LocalHostIP,53)
	w,r,done:=workerTestLink(ctx,h,target)
	defer w.Interrupt()
	defer r.Interrupt()
	b:=buf.New()
	copy(b.Extend(1),[]byte{1})
	other:=xnet.UDPDestination(xnet.LocalHostIP,54)
	b.UDP=&other
	if err:=w.WriteMultiBuffer(buf.MultiBuffer{b}); err!=nil { t.Fatal(err) }
	if err:=workerAwait(t,ctx,done); !errors.Is(err,errWorkerTarget) { t.Fatal("UDP peer change accepted",err) }
	if h.uplink.Value()!=0 { t.Fatal("invalid packet counted") }
}

func TestWorkerOutboundCancellation(t *testing.T){
	entered:=make(chan struct{})
	h,ctx:=workerOutboundFixture(t,func(f *workerproc.WorkerFlow){
		if f.Accept()!=nil { return }
		close(entered)
		<-f.Context().Done()
	})
	child,cancel:=context.WithCancel(ctx)
	defer cancel()
	w,r,done:=workerTestLink(child,h,xnet.TCPDestination(xnet.LocalHostIP,443))
	defer w.Interrupt()
	defer r.Interrupt()
	select { case <-entered: case <-ctx.Done(): t.Fatal(ctx.Err()) }
	cancel()
	if err:=workerAwait(t,ctx,done); err==nil { t.Fatal("cancelled flow succeeded") }
	select { case <-h.mux.Done(): t.Fatal("one flow cancelled generation"); default: }
}
