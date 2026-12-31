package workerproc

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

var parentFixtureAddr=netip.MustParseAddrPort("192.0.2.1:53")

func muxFixture(t *testing.T, handler WorkerHandler) (*ParentMux,context.Context) {
	t.Helper()
	p,w:=channelPair(t)
	ctx,cancel:=context.WithTimeout(context.Background(),4*time.Second)
	m,err:=newParentMux(ctx,p,time.Second,time.Second)
	if err!=nil { t.Fatal(err) }
	done:=make(chan error,1)
	go func(){ done<-ServeWorkerData(ctx,w,handler) }()
	t.Cleanup(func(){
		cancel()
		_=m.Close()
		select { case <-done: case <-time.After(time.Second): t.Error("worker not stopped") }
	})
	return m,ctx
}

func waitFlow(t *testing.T,ctx context.Context,f *ParentFlow) {
	t.Helper()
	select { case <-f.Done(): case <-ctx.Done(): t.Fatal("flow not retired") }
}

func TestParentMuxFlows(t *testing.T) {
	m,ctx:=muxFixture(t,func(f *WorkerFlow){
		if f.Accept()!=nil { return }
		for {
			frame,err:=f.Receive()
			if err!=nil { return }
			if f.Send(frame.Kind,frame.Data)!=nil { return }
			if frame.Kind==FinishTCP { return }
		}
	})
	type result struct{ f *ParentFlow; err error }
	out:=make(chan result,2)
	for _,kind:=range []FrameKind{OpenTCP,OpenUDP} {
		go func(k FrameKind){ f,e:=m.Open(ctx,k,parentFixtureAddr); out<-result{f,e} }(kind)
	}
	a,b:=<-out,<-out
	if a.err!=nil || b.err!=nil || a.f.id==b.f.id { t.Fatal("concurrent open failed",a.err,b.err) }
	tcp,udp:=a.f,b.f
	if tcp.kind!=OpenTCP { tcp,udp=udp,tcp }
	for _,f:=range []*ParentFlow{tcp,udp} {
		kind:=TCPData
		if f.kind==OpenUDP { kind=UDPData }
		if err:=f.Send(ctx,kind,[]byte{byte(f.id)}); err!=nil { t.Fatal(err) }
	}
	for _,f:=range []*ParentFlow{udp,tcp} {
		frame,err:=f.Receive(ctx)
		if err!=nil || len(frame.Data)!=1 || frame.Data[0]!=byte(f.id) { t.Fatal("misrouted payload",err) }
	}
	if err:=tcp.Send(ctx,FinishTCP,nil); err!=nil { t.Fatal(err) }
	frame,err:=tcp.Receive(ctx)
	if err!=nil || frame.Kind!=FinishTCP { t.Fatal("FIN lost",err) }
	waitFlow(t,ctx,tcp)
	if _,err:=tcp.Receive(ctx); !errors.Is(err,ErrDataClosed) { t.Fatal("retired flow readable",err) }
	if err:=udp.Send(ctx,UDPData,nil); err!=nil { t.Fatal(err) }
	if frame,err:=udp.Receive(ctx); err!=nil || frame.Kind!=UDPData || len(frame.Data)!=0 { t.Fatal("UDP lost",err) }
	_=udp.Close()
	waitFlow(t,ctx,udp)
	f,err:=m.Open(ctx,OpenTCP,parentFixtureAddr)
	if err!=nil || f.ID()!=3 { t.Fatal("ID reused",err) }
	_=f.Close()
	waitFlow(t,ctx,f)
}

func TestParentMuxOpenCancellation(t *testing.T) {
	m,ctx:=muxFixture(t,func(f *WorkerFlow){
		if f.id==1 { <-f.Context().Done(); return }
		if f.id==2 { return }
		if f.Accept()==nil { <-f.Context().Done() }
	})
	short,cancel:=context.WithTimeout(ctx,100*time.Millisecond)
	defer cancel()
	if _,err:=m.Open(short,OpenTCP,parentFixtureAddr); !errors.Is(err,context.DeadlineExceeded) { t.Fatal("open not cancelled",err) }
	if _,err:=m.Open(ctx,OpenTCP,parentFixtureAddr); !errors.Is(err,ErrFlowRejected) { t.Fatal("rejection missing",err) }
	f,err:=m.Open(ctx,OpenUDP,parentFixtureAddr)
	if err!=nil { t.Fatal(err) }
	_=f.Close()
	waitFlow(t,ctx,f)
}

func TestParentMuxOverflow(t *testing.T) {
	trigger:=make(chan struct{})
	m,ctx:=muxFixture(t,func(f *WorkerFlow){
		if f.Accept()!=nil { return }
		if f.id==1 {
			select { case <-trigger: case <-f.Context().Done(): return }
			for i:=0;i<parentQueueFrames+1;i++ {
				if f.Send(TCPData,[]byte{1})!=nil { return }
			}
		}
		<-f.Context().Done()
	})
	f,err:=m.Open(ctx,OpenTCP,parentFixtureAddr)
	if err!=nil { t.Fatal(err) }
	other,err:=m.Open(ctx,OpenUDP,parentFixtureAddr)
	if err!=nil { t.Fatal(err) }
	close(trigger)
	waitFlow(t,ctx,f)
	if _,err:=f.Receive(ctx); !errors.Is(err,ErrDataClosed) { t.Fatal("overflow did not close flow",err) }
	select { case <-m.Done(): t.Fatal("overflow retired generation"); default: }
	_=other.Close()
	waitFlow(t,ctx,other)
}

func TestParentMuxCloseDeadline(t *testing.T) {
	p,w:=channelPair(t)
	ctx,cancel:=context.WithTimeout(context.Background(),3*time.Second)
	defer cancel()
	m,err:=newParentMux(ctx,p,time.Second,100*time.Millisecond)
	if err!=nil { t.Fatal(err) }
	defer m.Close()
	peer:=make(chan error,1)
	go func(){
		f,err:=w.Receive(ctx)
		if err==nil { err=w.Send(ctx,Frame{Kind:Opened,Flow:f.Flow}) }
		if err==nil { _,err=w.Receive(ctx) }
		peer<-err
		// Deliberately omit worker CLOSE.
	}()
	f,err:=m.Open(ctx,OpenTCP,parentFixtureAddr)
	if err!=nil { t.Fatal(err) }
	_=f.Close()
	select { case err:=<-peer: if err!=nil { t.Fatal(err) }; case <-ctx.Done(): t.Fatal(ctx.Err()) }
	select { case <-m.Done(): if ctx.Err()!=nil { t.Fatal("only outer timeout fired") }; case <-ctx.Done(): t.Fatal("missing close deadline") }
	waitFlow(t,ctx,f)
}
