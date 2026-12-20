package bridge

import (
	"context"
	"io"
	"maps"
	"net/netip"
	"sync"
	"time"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
)

// Xray TUN keys UDP by local socket. A VMess worker association, however,
// is permanently bound to one remote IP:port. Split at the TUN boundary,
// before route selection, never by changing a running worker's target.
const (
	workerPeersPerSocket = 32
	workerPeerQueue      = 16
	workerUDPIdle        = 2 * time.Minute
)

type workerUDPRouter struct {
	ctx            context.Context
	cancel         context.CancelFunc
	sockets, peers chan struct{}
}

func newWorkerUDPRouter(ctx context.Context, done <-chan struct{}) *workerUDPRouter {
	life, cancel := context.WithCancel(ctx)
	go func() {
		select {
		case <-life.Done():
		case <-done:
			cancel()
		}
	}()
	return &workerUDPRouter{life, cancel, make(chan struct{}, workerproc.MaxActiveFlows), make(chan struct{}, workerproc.MaxActiveFlows)}
}

type workerUDPSocket struct {
	ctx     context.Context
	cancel  context.CancelFunc
	d       *trackingDispatcher
	idle    *time.Timer
	writer  buf.Writer
	writeMu sync.Mutex
	mu      sync.Mutex
	peers   map[netip.AddrPort]*workerUDPPeer
	wg      sync.WaitGroup
}

type workerUDPPeer struct {
	socket *workerUDPSocket
	ctx    context.Context
	cancel context.CancelFunc
	idle   *time.Timer
	dest   xnet.Destination
	queue  chan *buf.Buffer
}

// TimeoutWrapperReader does not forward Interrupt. In particular a TUN
// reader blocked on an empty packet queue must wake up on worker retirement.
func interruptWorkerUDP(link *transport.Link) {
	reader := link.Reader
	if wrapped, ok := reader.(*buf.TimeoutWrapperReader); ok {
		reader = wrapped.Reader
	}
	_ = common.Interrupt(reader)
	_ = common.Interrupt(link.Writer)
}

func (d *trackingDispatcher) dispatchWorkerUDP(ctx context.Context, first xnet.Destination, link *transport.Link) error {
	router := d.workerUDP
	if _, err := workerEndpoint(first); err != nil {
		interruptWorkerUDP(link)
		return err
	}
	if d.admission.blocks(ctx, first) {
		interruptWorkerUDP(link)
		return errServiceAdmission
	}
	select {
	case router.sockets <- struct{}{}:
		defer func() { <-router.sockets }()
	default:
		interruptWorkerUDP(link)
		return workerproc.ErrFlowLimit
	}
	ctx, cancel := context.WithCancel(ctx)
	retire := context.AfterFunc(router.ctx, cancel)
	defer retire()
	s := &workerUDPSocket{ctx: ctx, cancel: cancel, d: d, writer: link.Writer, peers: make(map[netip.AddrPort]*workerUDPPeer)}
	s.idle = time.AfterFunc(workerUDPIdle, cancel)
	interrupted := make(chan struct{})
	context.AfterFunc(ctx, func() {
		interruptWorkerUDP(link)
		close(interrupted)
	})
	defer func() {
		cancel()
		<-interrupted
		s.wg.Wait()
		s.idle.Stop()
	}()
	for ctx.Err() == nil && router.ctx.Err() == nil {
		mb, err := link.Reader.ReadMultiBuffer()
		for _, packet := range mb {
			if packet == nil {
				continue
			}
			target := first
			if packet.UDP != nil {
				target = *packet.UDP
			}
			if !s.enqueue(target, packet) {
				packet.Release()
			}
		}
		if err != nil {
			break
		}
	}
	return nil
}

// Never let a stalled, invalid or blocked peer consume another's queue.
// No retries or alternate routes when a bound is reached.
func (s *workerUDPSocket) enqueue(dest xnet.Destination, packet *buf.Buffer) bool {
	router := s.d.workerUDP
	if s.ctx.Err() != nil || router.ctx.Err() != nil || dest.Network != xnet.Network_UDP ||
		packet.IsEmpty() || packet.Len() > workerproc.V2FlyMaxUDPData {
		return false
	}
	key, err := workerEndpoint(dest)
	if err != nil || s.d.admission.blocks(s.ctx, dest) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.peers[key]
	if p != nil && p.ctx.Err() != nil {
		// Revocation is synchronous, retirement of the old pump need not be.
		delete(s.peers, key)
		p = nil
	}
	if p == nil {
		if len(s.peers) >= workerPeersPerSocket {
			return false
		}
		select {
		case router.peers <- struct{}{}:
		default:
			return false
		}
		// Register synchronously. The context visible in the peer map is
		// cancelled by revocation itself, before the old pump unwinds.
		ctx, cancel := context.WithCancel(workerPeerContext(s.ctx, dest))
		ctx, flow, err := s.d.admission.admit(ctx, dest)
		if err != nil {
			cancel()
			<-router.peers
			return false
		}
		p = &workerUDPPeer{socket: s, ctx: ctx, cancel: cancel, dest: dest, queue: make(chan *buf.Buffer, workerPeerQueue)}
		p.idle = time.AfterFunc(workerUDPIdle, cancel)
		s.peers[key] = p
		s.wg.Add(1)
		go p.run(key, flow)
	}
	if p.ctx.Err() != nil {
		return false
	}
	// The association itself now supplies the fixed peer.
	packet.UDP = nil
	select {
	case p.queue <- packet:
		p.idle.Reset(workerUDPIdle)
		s.idle.Reset(workerUDPIdle)
		return true
	default:
		return false
	}
}

// Dispatchers write to session and access metadata concurrently. Preserve
// the inbound identity and sniffing policy, isolate all mutable route state.
func workerPeerContext(ctx context.Context, dest xnet.Destination) context.Context {
	in := *session.InboundFromContext(ctx)
	ctx = session.ContextWithInbound(ctx, &in)
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{}})
	if content := session.ContentFromContext(ctx); content != nil {
		own := *content
		own.Attributes = maps.Clone(content.Attributes)
		ctx = session.ContextWithContent(ctx, &own)
	}
	if access := log.AccessMessageFromContext(ctx); access != nil {
		own := *access
		own.To = dest
		ctx = log.ContextWithAccessMessage(ctx, &own)
	}
	return ctx
}

func (p *workerUDPPeer) run(key netip.AddrPort, flow *serviceFlow) {
	s := p.socket
	defer s.wg.Done()
	_ = s.d.dispatchAdmittedLink(p.ctx, p.dest, &transport.Link{Reader: p, Writer: p}, flow)
	p.cancel()
	s.mu.Lock()
	if s.peers[key] == p {
		delete(s.peers, key)
	}
	p.idle.Stop()
	for len(p.queue) > 0 {
		(<-p.queue).Release()
	}
	<-s.d.workerUDP.peers
	s.mu.Unlock()
}

// Closing an individual outbound (including a firewall revocation) must
// never close the shared TUN reader or writer.
func (p *workerUDPPeer) Interrupt()   { p.cancel() }
func (p *workerUDPPeer) Close() error { p.cancel(); return nil }

func (p *workerUDPPeer) ReadMultiBuffer() (buf.MultiBuffer, error) {
	select {
	case <-p.ctx.Done():
		return nil, io.ErrClosedPipe
	case packet := <-p.queue:
		if p.ctx.Err() != nil {
			packet.Release()
			return nil, io.ErrClosedPipe
		}
		return buf.MultiBuffer{packet}, nil
	}
}

func (p *workerUDPPeer) WriteMultiBuffer(mb buf.MultiBuffer) error {
	s := p.socket
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if p.ctx.Err() != nil || s.d.workerUDP.ctx.Err() != nil || s.d.admission.blocks(p.ctx, p.dest) {
		buf.ReleaseMulti(mb)
		return io.ErrClosedPipe
	}
	for _, packet := range mb {
		if packet.UDP != nil && *packet.UDP != p.dest {
			buf.ReleaseMulti(mb)
			return errWorkerTarget
		}
		source := p.dest
		packet.UDP = &source
	}
	if err := s.writer.WriteMultiBuffer(mb); err != nil {
		s.cancel()
		return err
	}
	p.idle.Reset(workerUDPIdle)
	s.idle.Reset(workerUDPIdle)
	return nil
}
