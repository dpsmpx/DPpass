package workerproc

import (
	"context"
	"testing"
	"time"
)

func dispatchFixture(t *testing.T, handler WorkerHandler, openLimit, closeLimit time.Duration) (*DataChannel, context.Context) {
	t.Helper()
	p,w := channelPair(t)
	ctx,cancel := context.WithTimeout(context.Background(), 4*time.Second)
	done := make(chan error,1)
	go func(){ done <- serveWorkerData(ctx,w,handler,openLimit,closeLimit) }()
	t.Cleanup(func(){
		cancel()
		_ = p.Close()
		select {
		case <-done:
		case <-time.After(time.Second): t.Error("dispatcher did not stop")
		}
	})
	return p,ctx
}

func dispatchSend(t *testing.T,p *DataChannel,ctx context.Context,f Frame) {
	t.Helper()
	if err := p.Send(ctx,f); err != nil { t.Fatal(err) }
}
func dispatchReceive(t *testing.T,p *DataChannel,ctx context.Context,kind FrameKind,id uint32) Frame {
	t.Helper()
	f,err := p.Receive(ctx)
	if err != nil || f.Kind != kind || f.Flow != id { t.Fatalf("frame kind=%d id=%d err=%v; want %d/%d",f.Kind,f.Flow,err,kind,id) }
	return f
}

func TestWorkerDispatchConcurrentFlows(t *testing.T) {
	handler := func(f *WorkerFlow){
		if f.Endpoint().Port() != 53 || f.Accept()!=nil { return }
		for {
			frame,err := f.Receive()
			if err != nil { return }
			err = f.Send(frame.Kind,frame.Data)
			clear(frame.Data)
			if err != nil { return }
		}
	}
	p,ctx := dispatchFixture(t,handler,time.Second,time.Second)
	dispatchSend(t,p,ctx,flowOpen(OpenTCP,1))
	dispatchReceive(t,p,ctx,Opened,1)
	dispatchSend(t,p,ctx,flowOpen(OpenUDP,2))
	dispatchReceive(t,p,ctx,Opened,2)
	dispatchSend(t,p,ctx,Frame{TCPData,1,[]byte("synthetic")})
	if f := dispatchReceive(t,p,ctx,TCPData,1); string(f.Data)!="synthetic" { t.Fatal("TCP payload") }
	dispatchSend(t,p,ctx,Frame{UDPData,2,nil})
	if f := dispatchReceive(t,p,ctx,UDPData,2); len(f.Data)!=0 { t.Fatal("empty UDP datagram") }
	dispatchSend(t,p,ctx,Frame{FinishTCP,1,nil})
	dispatchReceive(t,p,ctx,FinishTCP,1)
	dispatchSend(t,p,ctx,Frame{CloseFlow,1,nil})
	dispatchReceive(t,p,ctx,CloseFlow,1)
	dispatchSend(t,p,ctx,Frame{CloseFlow,2,nil})
	dispatchReceive(t,p,ctx,CloseFlow,2)
	if p.table.Active()!=0 { t.Fatal("flows retained") }
}

func TestWorkerDispatchOverflowAndTimeout(t *testing.T) {
	handler := func(f *WorkerFlow){
		if f.id==1 {
			if f.Accept()!=nil { return }
			<-f.Context().Done()
			return
		}
		if f.id==3 { <-f.Context().Done(); return }
		if f.Accept()!=nil { return }
		frame,err := f.Receive()
		if err==nil { _=f.Send(frame.Kind,frame.Data); clear(frame.Data) }
		<-f.Context().Done()
	}
	p,ctx := dispatchFixture(t,handler,200*time.Millisecond,time.Second)
	dispatchSend(t,p,ctx,flowOpen(OpenTCP,1))
	dispatchReceive(t,p,ctx,Opened,1)
	for i:=0;i<workerQueueFrames+1;i++ {
		dispatchSend(t,p,ctx,Frame{TCPData,1,[]byte{1}})
	}
	dispatchReceive(t,p,ctx,CloseFlow,1)
	dispatchSend(t,p,ctx,Frame{CloseFlow,1,nil})
	dispatchSend(t,p,ctx,flowOpen(OpenUDP,2))
	dispatchReceive(t,p,ctx,Opened,2)
	dispatchSend(t,p,ctx,Frame{UDPData,2,[]byte{2}})
	if f:=dispatchReceive(t,p,ctx,UDPData,2); len(f.Data)!=1 || f.Data[0]!=2 { t.Fatal("unrelated flow failed") }
	dispatchSend(t,p,ctx,Frame{CloseFlow,2,nil})
	dispatchReceive(t,p,ctx,CloseFlow,2)
	dispatchSend(t,p,ctx,flowOpen(OpenTCP,3))
	dispatchReceive(t,p,ctx,Failed,3)
	dispatchSend(t,p,ctx,Frame{CloseFlow,3,nil})
}

func TestWorkerDispatchMissingCloseAck(t *testing.T) {
	p,ctx:=dispatchFixture(t,func(*WorkerFlow){},time.Second,100*time.Millisecond)
	dispatchSend(t,p,ctx,flowOpen(OpenTCP,1))
	dispatchReceive(t,p,ctx,Failed,1)
	// No CLOSE acknowledgement: the generation must be retired.
	if _,err:=p.Receive(ctx); err==nil || ctx.Err()!=nil { t.Fatal("close deadline did not retire channel",err) }
}
