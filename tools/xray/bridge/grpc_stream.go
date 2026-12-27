//go:build linux || windows

package bridge

import (
	"context"
	"net"
	"sync"

	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/grpc"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Xray's client closes its gRPC stream with CloseSend. grpc-go forbids
// concurrent SendMsg and CloseSend. Keep Xray's dialer, credentials and
// framing, but serialize shutdown with I/O on this logical stream only.
const managedGRPC = "dppass-grpc"

func init() {
	common.Must(internet.RegisterProtocolConfigCreator(managedGRPC, func() interface{} { return &grpc.Config{} }))
	common.Must(internet.RegisterTransportDialer(managedGRPC, guardStreamDial(dialGRPCStream)))
}

func dialGRPCStream(ctx context.Context, dest xnet.Destination, settings *internet.MemoryStreamConfig) (stat.Connection, error) {
	stream, cancel := context.WithCancel(ctx)
	conn, err := grpc.Dial(stream, dest, settings)
	if err != nil {
		cancel()
		return nil, err
	}
	return &grpcStream{Conn: conn, ctx: stream, cancel: cancel}, nil
}

type grpcStream struct {
	net.Conn
	ctx         context.Context
	cancel      context.CancelFunc
	read, write sync.Mutex
	closeOnce   sync.Once
	closeErr    error
}

func (s *grpcStream) Read(b []byte) (int, error) {
	s.read.Lock()
	defer s.read.Unlock()
	if s.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	return s.Conn.Read(b)
}

func (s *grpcStream) Write(b []byte) (int, error) {
	s.write.Lock()
	defer s.write.Unlock()
	if s.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	return s.Conn.Write(b)
}

func (s *grpcStream) Close() error {
	s.closeOnce.Do(func() {
		// Unblock a pending Recv or flow-controlled Send before waiting
		// for exclusive access. Other streams on the channel keep running.
		s.cancel()
		s.write.Lock()
		defer s.write.Unlock()
		s.read.Lock()
		defer s.read.Unlock()
		s.closeErr = s.Conn.Close()
	})
	return s.closeErr
}
