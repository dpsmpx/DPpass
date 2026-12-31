package workerproc

import (
	"context"
	"errors"
	"io"
	"net/netip"
)

// V2FlyMaxUDPData is the explicit conservative bound of the pinned VMess
// candidate, not the general IPC codec limit. Empty datagrams are unsupported.
const V2FlyMaxUDPData = 1400

var ErrDatagramSize = errors.New("worker: unsupported datagram size")

// TCPStream is a context-aware byte stream. It intentionally does not
// implement net.Conn: cancellation cannot interrupt a committed IPC frame
// without corrupting other flows. The generation has its own write limit.
type TCPStream struct {
	flow *ParentFlow
	readGate, writeGate chan struct{}
	pending []byte // owned under readGate
	eof bool
	writeFIN bool // owned under writeGate
}

type UDPAssociation struct {
	flow *ParentFlow
	readGate, writeGate chan struct{}
}

func (m *ParentMux) DialTCP(ctx context.Context, endpoint netip.AddrPort) (*TCPStream,error) {
	f,err:=m.Open(ctx,OpenTCP,endpoint)
	if err!=nil { return nil,err }
	return &TCPStream{flow:f,readGate:make(chan struct{},1),writeGate:make(chan struct{},1)},nil
}

func (m *ParentMux) DialUDP(ctx context.Context, endpoint netip.AddrPort) (*UDPAssociation,error) {
	f,err:=m.Open(ctx,OpenUDP,endpoint)
	if err!=nil { return nil,err }
	return &UDPAssociation{flow:f,readGate:make(chan struct{},1),writeGate:make(chan struct{},1)},nil
}

func enterStream(ctx context.Context, gate chan struct{}) error {
	select {
	case <-ctx.Done(): return ctx.Err()
	case gate<-struct{}{}:
	}
	if err:=ctx.Err(); err!=nil { <-gate; return err }
	return nil
}

func (s *TCPStream) Done() <-chan struct{} { return s.flow.Done() }

func (s *TCPStream) Close() error {
	// Cancel Receive before acquiring its gate. No new read can accept
	// buffered payload after the flow is locally discarded.
	err:=s.flow.Close()
	s.readGate<-struct{}{}
	clear(s.pending)
	s.pending=nil
	<-s.readGate
	return err
}

func (s *TCPStream) Read(ctx context.Context, dst []byte) (int,error) {
	if len(dst)==0 { return 0,nil }
	if err:=enterStream(ctx,s.readGate); err!=nil { return 0,err }
	defer func(){ <-s.readGate }()
	if s.flow.Closed() {
		clear(s.pending); s.pending=nil
		return 0,ErrDataClosed
	}
	if s.eof { return 0,io.EOF }
	if len(s.pending)==0 {
		frame,err:=s.flow.Receive(ctx)
		if err!=nil { return 0,err }
		if frame.Kind==FinishTCP { s.eof=true; return 0,io.EOF }
		if frame.Kind!=TCPData || len(frame.Data)==0 {
			clear(frame.Data); _=s.flow.Close(); return 0,ErrProtocol
		}
		s.pending=frame.Data
	}
	n:=copy(dst,s.pending)
	clear(s.pending[:n])
	s.pending=s.pending[n:]
	if len(s.pending)==0 { s.pending=nil }
	return n,nil
}

// Write returns bytes accepted by IPC, not bytes delivered to the remote host.
func (s *TCPStream) Write(ctx context.Context, src []byte) (int,error) {
	if err:=enterStream(ctx,s.writeGate); err!=nil { return 0,err }
	defer func(){ <-s.writeGate }()
	if s.writeFIN || s.flow.Closed() { return 0,ErrDataClosed }
	total:=0
	for len(src)>0 {
		n:=min(len(src),MaxTCPData)
		if err:=s.flow.Send(ctx,TCPData,src[:n]); err!=nil { return total,err }
		total+=n
		src=src[n:]
	}
	return total,nil
}

func (s *TCPStream) CloseWrite(ctx context.Context) error {
	if err:=enterStream(ctx,s.writeGate); err!=nil { return err }
	defer func(){ <-s.writeGate }()
	if s.writeFIN { return nil }
	if err:=s.flow.Send(ctx,FinishTCP,nil); err!=nil { return err }
	s.writeFIN=true
	return nil
}

func (s *UDPAssociation) Done() <-chan struct{} { return s.flow.Done() }
func (s *UDPAssociation) Close() error { return s.flow.Close() }

func (s *UDPAssociation) Send(ctx context.Context, data []byte) error {
	if len(data)==0 || len(data)>V2FlyMaxUDPData { return ErrDatagramSize }
	if err:=enterStream(ctx,s.writeGate); err!=nil { return err }
	defer func(){ <-s.writeGate }()
	return s.flow.Send(ctx,UDPData,data)
}

// Receive transfers ownership of exactly one datagram; no truncation.
func (s *UDPAssociation) Receive(ctx context.Context) ([]byte,error) {
	if err:=enterStream(ctx,s.readGate); err!=nil { return nil,err }
	defer func(){ <-s.readGate }()
	frame,err:=s.flow.Receive(ctx)
	if err!=nil { return nil,err }
	if frame.Kind!=UDPData || len(frame.Data)==0 || len(frame.Data)>V2FlyMaxUDPData {
		clear(frame.Data)
		_=s.flow.Close()
		return nil,ErrDatagramSize
	}
	return frame.Data,nil
}
