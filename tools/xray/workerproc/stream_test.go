package workerproc

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

func streamEcho(f *WorkerFlow) {
	if f.Accept()!=nil { return }
	for {
		frame,err:=f.Receive()
		if err!=nil { return }
		err=f.Send(frame.Kind,frame.Data)
		clear(frame.Data)
		if err!=nil || frame.Kind==FinishTCP { return }
	}
}

func TestTCPStreamPartialReadAndFIN(t *testing.T) {
	m,ctx:=muxFixture(t,streamEcho)
	s,err:=m.DialTCP(ctx,parentFixtureAddr)
	if err!=nil { t.Fatal(err) }
	defer s.Close()
	data:=[]byte("synthetic stream")
	if n,err:=s.Write(ctx,data); err!=nil || n!=len(data) { t.Fatal(n,err) }
	var got []byte
	buf:=make([]byte,3)
	for len(got)<len(data) {
		n,err:=s.Read(ctx,buf)
		if err!=nil { t.Fatal(err) }
		got=append(got,buf[:n]...)
	}
	if !bytes.Equal(got,data) { t.Fatal("partial reads corrupted data") }
	if err:=s.CloseWrite(ctx); err!=nil { t.Fatal(err) }
	if err:=s.CloseWrite(ctx); err!=nil { t.Fatal(err) }
	for i:=0;i<2;i++ {
		if n,err:=s.Read(ctx,buf); n!=0 || !errors.Is(err,io.EOF) { t.Fatal("missing EOF",n,err) }
	}
	if n,err:=s.Write(ctx,data); n!=0 || !errors.Is(err,ErrDataClosed) { t.Fatal("write after FIN",n,err) }
}

func TestTCPStreamWriteChunks(t *testing.T) {
	got:=make(chan int,2)
	m,ctx:=muxFixture(t,func(f *WorkerFlow){
		if f.Accept()!=nil { return }
		for i:=0;i<2;i++ {
			frame,err:=f.Receive()
			if err!=nil { return }
			got<-len(frame.Data)
		}
		<-f.Context().Done()
	})
	s,err:=m.DialTCP(ctx,parentFixtureAddr)
	if err!=nil { t.Fatal(err) }
	defer s.Close()
	data:=make([]byte,MaxTCPData+17)
	if n,err:=s.Write(ctx,data); err!=nil || n!=len(data) { t.Fatal(n,err) }
	for _,want:=range []int{MaxTCPData,17} {
		select { case n:=<-got: if n!=want { t.Fatal("bad chunk",n,want) }; case <-ctx.Done(): t.Fatal(ctx.Err()) }
	}
}

func TestUDPAssociationBoundaries(t *testing.T) {
	m,ctx:=muxFixture(t,streamEcho)
	u,err:=m.DialUDP(ctx,parentFixtureAddr)
	if err!=nil { t.Fatal(err) }
	defer u.Close()
	for _,n:=range []int{0,V2FlyMaxUDPData+1} {
		if err:=u.Send(ctx,make([]byte,n)); !errors.Is(err,ErrDatagramSize) { t.Fatal("bad size admitted",err) }
	}
	for _,n:=range []int{1,1200,V2FlyMaxUDPData} {
		data:=bytes.Repeat([]byte{byte(n)},n)
		if err:=u.Send(ctx,data); err!=nil { t.Fatal(err) }
		reply,err:=u.Receive(ctx)
		if err!=nil || !bytes.Equal(reply,data) { t.Fatal("datagram mismatch",err) }
	}
}

func TestStreamReadCancellation(t *testing.T) {
	m,ctx:=muxFixture(t,streamEcho)
	s,err:=m.DialTCP(ctx,parentFixtureAddr)
	if err!=nil { t.Fatal(err) }
	defer s.Close()
	short,cancel:=context.WithTimeout(ctx,50*time.Millisecond)
	defer cancel()
	if n,err:=s.Read(short,make([]byte,1)); n!=0 || !errors.Is(err,context.DeadlineExceeded) { t.Fatal(n,err) }
	if _,err:=s.Write(ctx,[]byte{9,8}); err!=nil { t.Fatal(err) }
	buf:=make([]byte,1)
	if n,err:=s.Read(ctx,buf); n!=1 || err!=nil || buf[0]!=9 { t.Fatal("read after cancellation",n,err) }
	_=s.Close()
	if n,err:=s.Read(ctx,buf); n!=0 || !errors.Is(err,ErrDataClosed) { t.Fatal("local close exposed pending bytes",n,err) }
}
