//go:build linux

package workerproc

import (
	"context"
	"errors"
	"testing"
	"time"
)

func sessionFixture(t *testing.T)*ProtectedWorkerSession {
	t.Helper()
	s:=&ProtectedWorkerSession{supervisor:dataFixture(t)}
	t.Cleanup(func(){ if err:=s.Stop(context.Background()); err!=nil { t.Error(err) } })
	return s
}

func TestProtectedWorkerSessionRestart(t *testing.T){
	s:=sessionFixture(t)
	ctx,cancel:=context.WithTimeout(context.Background(),8*time.Second)
	defer cancel()
	var old *ParentMux
	for i:=0;i<2;i++ {
		start,cancelStart:=context.WithTimeout(ctx,2*time.Second)
		m,err:=s.Start(start,ctx,[]byte("synthetic config"),freshIPSocket)
		cancelStart()
		if err!=nil || !s.Running() { t.Fatal("session start",err) }
		if _,err:=s.Start(ctx,ctx,[]byte("synthetic config"),freshIPSocket); !errors.Is(err,ErrBusy) {
			t.Fatal("duplicate start accepted",err)
		}
		if old!=nil {
			if _,err:=old.DialTCP(ctx,parentFixtureAddr); !errors.Is(err,ErrDataClosed) {
				t.Fatal("stale generation reopened",err)
			}
		}
		stream,err:=m.DialTCP(ctx,parentFixtureAddr)
		if err!=nil { t.Fatal(err) }
		if n,err:=stream.Write(ctx,[]byte("test")); n!=4 || err!=nil { t.Fatal(n,err) }
		data:=make([]byte,4)
		if n,err:=stream.Read(ctx,data); n!=4 || err!=nil || string(data)!="test" { t.Fatal("echo",n,err) }
		_=stream.Close()
		if err:=s.Stop(ctx); err!=nil || s.Running() { t.Fatal("session stop",err) }
		select { case <-m.Done(): default: t.Fatal("mux not retired") }
		old=m
	}
}

func TestProtectedWorkerSessionLifetime(t *testing.T){
	s:=sessionFixture(t)
	ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
	defer cancel()
	life,end:=context.WithCancel(ctx)
	defer end()
	m,err:=s.Start(ctx,life,[]byte("synthetic config"),freshIPSocket)
	if err!=nil { t.Fatal(err) }
	f,err:=m.DialUDP(ctx,parentFixtureAddr)
	if err!=nil { t.Fatal(err) }
	end()
	select { case <-m.Done(): case <-ctx.Done(): t.Fatal("generation not retired") }
	if s.Running() { t.Fatal("cancelled generation running") }
	if _,err:=s.Start(ctx,ctx,[]byte("synthetic config"),freshIPSocket); !errors.Is(err,ErrBusy) {
		t.Fatal("ownership released without Stop",err)
	}
	if err:=s.Stop(ctx); err!=nil { t.Fatal(err) }
	select { case <-f.Done(): default: t.Fatal("flow not retired") }
}

func TestProtectedWorkerSessionDenied(t *testing.T){
	s:=sessionFixture(t)
	ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
	defer cancel()
	if m,err:=s.Start(ctx,ctx,[]byte("synthetic config"),func(int)bool{return false}); m!=nil || err==nil {
		t.Fatal("denied worker admitted")
	}
	if s.Running() { t.Fatal("denied generation running") }
	if err:=s.Stop(ctx); err!=nil { t.Fatal(err) }
	if _,err:=s.Start(ctx,ctx,[]byte("synthetic config"),freshIPSocket); err!=nil { t.Fatal(err) }
}
