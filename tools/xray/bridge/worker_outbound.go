//go:build linux || windows

package bridge

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"time"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

var errWorkerTarget = errors.New("worker outbound: unsupported destination")
const workerHalfCloseLimit = 5 * time.Second

// workerOutbound is deliberately not registered in the production config
// loader. Its owner supplies an exclusive, already protected generation.
// It never dials a socket, resolves a name or falls back to Xray freedom.
type workerOutbound struct {
	mux *workerproc.ParentMux
	uplink, downlink proxyCounter
}

func workerEndpoint(target xnet.Destination) (netip.AddrPort,error) {
	if !target.IsValid() || target.Address==nil || !target.Address.Family().IsIP() ||
		(target.Network!=xnet.Network_TCP && target.Network!=xnet.Network_UDP) {
		return netip.AddrPort{},errWorkerTarget
	}
	ip,ok:=netip.AddrFromSlice(target.Address.IP())
	if !ok { return netip.AddrPort{},errWorkerTarget }
	endpoint:=netip.AddrPortFrom(ip.Unmap(),uint16(target.Port))
	if _,err:=workerproc.OpenFrame(workerproc.OpenTCP,1,endpoint); err!=nil {
		return netip.AddrPort{},errWorkerTarget
	}
	return endpoint,nil
}

func (h *workerOutbound) process(ctx context.Context, link *proxyLink) error {
	if h.mux==nil || link==nil || link.Reader==nil || link.Writer==nil {
		return errWorkerTarget
	}
	// The caller owns routing. Do not select another destination or
	// reconstruct it from untrusted packet metadata.
	outbounds:=session.OutboundsFromContext(ctx)
	if len(outbounds)==0 || outbounds[len(outbounds)-1]==nil {
		return errWorkerTarget
	}
	target:=outbounds[len(outbounds)-1].Target
	endpoint,err:=workerEndpoint(target)
	if err!=nil { return err }
	ctx,cancel:=context.WithCancel(ctx)
	defer cancel()

	var up,down func()error
	var closeFlow func()error
	switch target.Network {
	case xnet.Network_TCP:
		s,err:=h.mux.DialTCP(ctx,endpoint)
		if err!=nil { return err }
		closeFlow=s.Close
		up=func()error{ return h.tcpUp(ctx,s,link.Reader) }
		down=func()error{ return h.tcpDown(ctx,s,link.Writer) }
	case xnet.Network_UDP:
		s,err:=h.mux.DialUDP(ctx,endpoint)
		if err!=nil { return err }
		closeFlow=s.Close
		up=func()error{ return h.udpUp(ctx,s,link.Reader,endpoint) }
		down=func()error{ return h.udpDown(ctx,s,link.Writer,target) }
	default:
		return errWorkerTarget
	}
	defer closeFlow()
	// Both pumps are joined. In error paths interrupt the Link before
	// waiting for a blocked ReadMultiBuffer/WriteMultiBuffer.
	interrupt:=func(){
		_ = common.Interrupt(link.Reader)
		_ = common.Interrupt(link.Writer)
	}
	done:=make(chan error,2)
	go func(){ done<-up() }()
	go func(){ done<-down() }()
	var result error
	select {
	case result=<-done:
		if result==nil && target.Network==xnet.Network_TCP {
			timer:=time.NewTimer(workerHalfCloseLimit)
			defer timer.Stop()
			select {
			case result=<-done:
				if result!=nil { interrupt() }
				return result
			case <-ctx.Done(): result=ctx.Err()
			case <-h.mux.Done(): result=workerproc.ErrDataClosed
			case <-timer.C: result=context.DeadlineExceeded
			}
		} else if result==nil {
			result=workerproc.ErrDataClosed
		}
		cancel()
		interrupt()
		<-done
	case <-ctx.Done():
		result=ctx.Err()
		cancel()
		interrupt()
		<-done
		<-done
	case <-h.mux.Done():
		result=workerproc.ErrDataClosed
		cancel()
		interrupt()
		<-done
		<-done
	}
	return result
}

func workerCount(c proxyCounter,n int) {
	if c!=nil && n>0 { c.Add(int64(n)) }
}

func (h *workerOutbound) tcpUp(ctx context.Context,s *workerproc.TCPStream,r buf.Reader)error {
	for {
		mb,readErr:=r.ReadMultiBuffer()
		var writeErr error
		for _,b:=range mb {
			if b==nil || b.IsEmpty() { continue }
			n,err:=s.Write(ctx,b.Bytes())
			workerCount(h.uplink,n)
			if err!=nil { writeErr=err; break }
		}
		buf.ReleaseMulti(mb)
		if writeErr!=nil { return writeErr }
		if readErr!=nil {
			if errors.Is(readErr,io.EOF) { return s.CloseWrite(ctx) }
			return readErr
		}
	}
}

// После WriteMultiBuffer получатель владеет буфером. Сохраняем размер
// заранее и в любом случае возвращаем ошибку отзыва без повтора записи.
func (h *workerOutbound) writeDown(w buf.Writer, b *buf.Buffer) error {
	n := int(b.Len())
	err := w.WriteMultiBuffer(buf.MultiBuffer{b})
	if err == nil || errors.Is(err, errServiceRevokedAfterWrite) {
		workerCount(h.downlink, n)
	}
	return err
}

func (h *workerOutbound) tcpDown(ctx context.Context,s *workerproc.TCPStream,w buf.Writer)error {
	data:=make([]byte,buf.Size)
	defer clear(data)
	for {
		n,err:=s.Read(ctx,data)
		if n>0 {
			b:=buf.New()
			copy(b.Extend(int32(n)),data[:n])
			if e:=h.writeDown(w,b); e!=nil { return e }
		}
		if err!=nil {
			if errors.Is(err,io.EOF) { return common.Close(w) }
			return err
		}
	}
}

func (h *workerOutbound) udpUp(ctx context.Context,s *workerproc.UDPAssociation,r buf.Reader,endpoint netip.AddrPort)error {
	for {
		mb,readErr:=r.ReadMultiBuffer()
		var writeErr error
		for _,b:=range mb {
			if b==nil { continue }
			if b.UDP!=nil {
				other,err:=workerEndpoint(*b.UDP)
				if err!=nil || b.UDP.Network!=xnet.Network_UDP || other!=endpoint {
					writeErr=errWorkerTarget; break
				}
			}
			if err:=s.Send(ctx,b.Bytes()); err!=nil { writeErr=err; break }
			workerCount(h.uplink,int(b.Len()))
		}
		buf.ReleaseMulti(mb)
		if writeErr!=nil { return writeErr }
		if readErr!=nil { return readErr }
	}
}

func (h *workerOutbound) udpDown(ctx context.Context,s *workerproc.UDPAssociation,w buf.Writer,target xnet.Destination)error {
	for {
		data,err:=s.Receive(ctx)
		if err!=nil { return err }
		n:=len(data)
		b:=buf.New()
		copy(b.Extend(int32(n)),data)
		clear(data)
		source:=target
		b.UDP=&source
		if err:=h.writeDown(w,b); err!=nil { return err }
	}
}
