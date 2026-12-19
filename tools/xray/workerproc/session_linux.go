//go:build linux

package workerproc

import (
	"context"
	"errors"
	"sync"
)

// ProtectedWorkerSession is a single owner of a protected worker generation.
// The executable is a trusted platform choice, not a subscription field.
// Executable integrity must be verified by the platform before construction.
type ProtectedWorkerSession struct {
	mu sync.Mutex
	supervisor *Supervisor
	mux *ParentMux
	owned bool // retained even if startup or shutdown could not confirm exit
}

func NewProtectedWorkerSession(executable string) (*ProtectedWorkerSession,error) {
	s,err:=New(executable,[]string{"--data"})
	if err!=nil { return nil,err }
	return &ProtectedWorkerSession{supervisor:s},nil
}

// Start separates the handshake deadline from the generation lifetime.
// The caller must call Stop even after lifetime cancellation; it proves
// process retirement before any successor may start.
func (s *ProtectedWorkerSession) Start(ctx,lifetime context.Context,config []byte,protect func(int)bool)(*ParentMux,error) {
	if ctx==nil || lifetime==nil || ctx.Err()!=nil || lifetime.Err()!=nil || s.supervisor==nil {
		return nil,ErrStart
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.owned { return nil,ErrBusy }
	if ctx.Err()!=nil || lifetime.Err()!=nil { return nil,ErrStart }
	s.owned=true
	channel,err:=s.supervisor.StartProtectedData(ctx,config,protect)
	if err==nil {
		if ctx.Err()!=nil || lifetime.Err()!=nil {
			err=ErrStart
		} else {
			s.mux,err=NewParentMux(lifetime,channel)
		}
	}
	if err!=nil {
		if stopErr:=s.supervisor.Stop(context.Background()); stopErr!=nil {
			return nil,errors.Join(err,stopErr)
		}
		s.owned=false
		return nil,err
	}
	return s.mux,nil
}

func (s *ProtectedWorkerSession) Running()bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.owned || s.mux==nil || !s.supervisor.Running() { return false }
	select {
	case <-s.mux.ctx.Done(): return false
	case <-s.mux.channel.Done(): return false
	default: return true
	}
}

// Stop retains ownership on an uncertain process exit. Do not remove the
// platform protector or start a replacement until this method succeeds.
func (s *ProtectedWorkerSession) Stop(ctx context.Context)error {
	if ctx==nil { return ErrStop }
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.owned { return nil }
	err:=s.supervisor.Stop(ctx)
	if s.mux!=nil {
		_=s.mux.Close()
		s.mux=nil
	}
	if err==nil { s.owned=false }
	return err
}
