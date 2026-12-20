package bridge

import (
	"errors"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

func servicePacket(peer *xnet.Destination, id byte) *buf.Buffer {
	b := buf.New()
	b.Extend(1)[0] = id
	b.UDP = peer
	return b
}

func TestServiceAdmissionTunUDPChecksEachPeer(t *testing.T) {
	gate := &serviceAdmission{scope: "tun"}
	original := xnet.UDPDestination(xnet.ParseAddress("192.0.2.33"), 123)
	_, flow, err := gate.admit(serviceContext("tun-in"), original)
	if err != nil || flow == nil {
		t.Fatal("missing initial UDP flow", err)
	}
	defer flow.abort()
	in, send := pipe.New(pipe.WithSizeLimit(4096))
	recv, out := pipe.New(pipe.WithSizeLimit(4096))
	link := &transport.Link{Reader: in, Writer: out}
	if !flow.attach(link) {
		t.Fatal("attach")
	}
	wrapped := flow.wrap(link)
	denied := xnet.UDPDestination(xnet.ParseAddress("203.0.113.5"), 443)
	denied6 := xnet.UDPDestination(xnet.ParseAddress("2001:db8::1"), 443)
	allowed := xnet.UDPDestination(denied.Address, 53)
	mixed := func() buf.MultiBuffer {
		return buf.MultiBuffer{servicePacket(&denied, 1), servicePacket(&allowed, 2), servicePacket(&denied6, 3), servicePacket(nil, 4)}
	}
	check := func(r buf.TimeoutReader) {
		t.Helper()
		mb, err := r.ReadMultiBufferTimeout(time.Second)
		defer buf.ReleaseMulti(mb)
		if err != nil || len(mb) != 2 || mb[0].Byte(0) != 2 || mb[0].UDP != &allowed || mb[1].Byte(0) != 4 || mb[1].UDP != nil {
			t.Fatalf("unexpected UDP peers: %d %v", len(mb), err)
		}
	}
	// The initial dispatch stays allowed even after an explicit update.
	if err := send.WriteMultiBuffer(mixed()); err != nil {
		t.Fatal(err)
	}
	if err := gate.replace([]byte("v1\t0\t1\ttun\n-\t203.0.113.0/24,2001:db8::/32\tudp\t443")); err != nil {
		t.Fatal(err)
	}
	check(wrapped.Reader.(buf.TimeoutReader))
	if err := wrapped.Writer.WriteMultiBuffer(mixed()); err != nil {
		t.Fatal(err)
	}
	check(recv)
	if err := wrapped.Writer.WriteMultiBuffer(buf.MultiBuffer{servicePacket(&denied, 1)}); err != nil {
		t.Fatal(err)
	}
	if err := gate.replace([]byte("v1\t1\t2\ttun")); err != nil {
		t.Fatal(err)
	}
	if err := wrapped.Writer.WriteMultiBuffer(buf.MultiBuffer{servicePacket(&denied, 5)}); err != nil {
		t.Fatal(err)
	}
	mb, err := recv.ReadMultiBufferTimeout(time.Second)
	defer buf.ReleaseMulti(mb)
	if err != nil || len(mb) != 1 || mb[0].Byte(0) != 5 {
		t.Fatal("cleared policy did not admit exactly the new datagram", err)
	}
}

func TestServiceAdmissionTunUDPDroppedBatchKeepsDeadlineAndEOF(t *testing.T) {
	gate := &serviceAdmission{scope: "tun"}
	if err := gate.replace([]byte("v1\t0\t1\ttun\n-\t203.0.113.5/32\tudp\t443")); err != nil {
		t.Fatal(err)
	}
	denied := xnet.UDPDestination(xnet.ParseAddress("203.0.113.5"), 443)
	_, flow, err := gate.admit(serviceContext("tun-in"), xnet.UDPDestination(xnet.LocalHostIP, 53))
	if err != nil || flow == nil {
		t.Fatal("admission", err)
	}
	defer flow.abort()
	in, send := pipe.New(pipe.WithSizeLimit(4096))
	r := &serviceFlowReader{Reader: in, flow: flow}
	drop := func() {
		if err := send.WriteMultiBuffer(buf.MultiBuffer{servicePacket(&denied, 1)}); err != nil {
			t.Fatal(err)
		}
	}
	drop()
	if mb, err := r.ReadMultiBufferTimeout(10 * time.Millisecond); len(mb) != 0 || !errors.Is(err, buf.ErrReadTimeout) || flow.readDone.Load() {
		t.Fatal("wrong timeout", err)
	}
	drop()
	if err := send.Close(); err != nil {
		t.Fatal(err)
	}
	if mb, err := r.ReadMultiBuffer(); len(mb) != 0 || !errors.Is(err, io.EOF) || !flow.readDone.Load() {
		t.Fatal("wrong EOF", err)
	}
}
