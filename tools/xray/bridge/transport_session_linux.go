//go:build linux

package bridge

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/encoding/protowire"
)

// Xray's gRPC and SplitHTTP clients cache physical connections beyond
// core.Close. Their background dials can have a fresh context. Carry the
// owner with the stream settings, not the current protector or server IP.
// Only the in-memory SenderConfig crosses this protobuf boundary. This
// private field is never accepted from JSON or sent on the network.
const transportOwnerField = 51001

var activeTransport atomic.Pointer[transportSession]

type transportSession struct {
	id      uint64
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	dials   sync.WaitGroup
	sockets map[*transportSocket]struct{}
}

func tagTransportSocket(stream *internet.StreamConfig, id uint64) error {
	if stream.SocketSettings == nil {
		stream.SocketSettings = &internet.SocketConfig{}
	}
	opt := stream.SocketSettings.ProtoReflect()
	if id == 0 || opt.Descriptor().Fields().ByNumber(transportOwnerField) != nil || len(opt.GetUnknown()) != 0 {
		return errors.New("transport socket owner field conflict")
	}
	field := protowire.AppendTag(nil, transportOwnerField, protowire.Fixed64Type)
	opt.SetUnknown(protowire.AppendFixed64(field, id))
	return nil
}

func activateTransportSession(id uint64) {
	ctx, cancel := context.WithCancel(context.Background())
	activeTransport.Store(&transportSession{id: id, ctx: ctx, cancel: cancel, sockets: make(map[*transportSocket]struct{})})
}

// The outer wrapper leaves direct traffic, other transports and the
// existing protection and passive TCP measurements on their usual path.
type transportDialer struct{ internet.SystemDialer }

func (d transportDialer) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, opt *internet.SocketConfig) (net.Conn, error) {
	if opt == nil || len(opt.ProtoReflect().GetUnknown()) == 0 {
		return d.SystemDialer.Dial(ctx, src, dest, opt)
	}
	raw := opt.ProtoReflect().GetUnknown()
	field, kind, n := protowire.ConsumeTag(raw)
	if field != transportOwnerField || kind != protowire.Fixed64Type || n < 0 || len(raw) != n+8 {
		return nil, net.ErrClosed
	}
	id, _ := protowire.ConsumeFixed64(raw[n:])
	owner := activeTransport.Load()
	if owner == nil || owner.id != id {
		return nil, net.ErrClosed
	}
	owner.mu.Lock()
	if owner.ctx.Err() != nil {
		owner.mu.Unlock()
		return nil, net.ErrClosed
	}
	owner.dials.Add(1)
	owner.mu.Unlock()
	defer owner.dials.Done()
	dial, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(owner.ctx, cancel)
	defer stop()
	conn, err := d.SystemDialer.Dial(dial, src, dest, opt)
	if err != nil {
		return nil, err
	}
	return owner.admit(conn)
}

type transportSocket struct {
	owner  *transportSession
	socket io.Closer
	once   sync.Once
	err    error
}

func (s *transportSocket) close() error {
	s.once.Do(func() {
		s.err = s.socket.Close()
		s.owner.mu.Lock()
		delete(s.owner.sockets, s)
		s.owner.mu.Unlock()
	})
	return s.err
}

type transportTCP struct {
	*net.TCPConn
	lease *transportSocket
}

func (c *transportTCP) Close() error { return c.lease.close() }

type transportUDP struct {
	*net.UDPConn
	lease *transportSocket
}

func (c *transportUDP) Close() error { return c.lease.close() }

func (s *transportSession) admit(conn net.Conn) (net.Conn, error) {
	lease := &transportSocket{owner: s, socket: conn}
	var owned net.Conn
	switch c := conn.(type) {
	case *net.TCPConn:
		owned = &transportTCP{c, lease}
	case *xnet.PacketConnWrapper:
		// XHTTP over HTTP/3 takes the PacketConn out of the wrapper.
		if udp, ok := c.PacketConn.(*net.UDPConn); ok {
			owned = &xnet.PacketConnWrapper{PacketConn: &transportUDP{udp, lease}, Dest: c.Dest}
		}
	}
	s.mu.Lock()
	if owned != nil && s.ctx.Err() == nil {
		s.sockets[lease] = struct{}{}
		s.mu.Unlock()
		return owned, nil
	}
	s.mu.Unlock()
	_ = conn.Close()
	return nil, net.ErrClosed
}

// Called with bridge.mu held. Do not hold the registry lock across Close.
// A late successful dial closes its own socket before signalling Done.
func retireTransportSession() error {
	s := activeTransport.Swap(nil)
	if s == nil {
		return nil
	}
	s.mu.Lock()
	s.cancel()
	sockets := make([]*transportSocket, 0, len(s.sockets))
	for socket := range s.sockets {
		sockets = append(sockets, socket)
	}
	s.mu.Unlock()
	var result error
	for _, socket := range sockets {
		if err := socket.close(); err != nil && !errors.Is(err, net.ErrClosed) {
			result = errors.Join(result, err)
		}
	}
	done := make(chan struct{})
	go func() { s.dials.Wait(); close(done) }()
	select {
	case <-done:
		return result
	case <-time.After(2 * time.Second):
		return errors.Join(result, errors.New("transport dial retirement unconfirmed"))
	}
}
