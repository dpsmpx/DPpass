//go:build linux || windows

package bridge

import (
	"errors"
	"io"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
)

// Получатель отзывает разрешение между приёмом буфера и возвратом
// из WriteMultiBuffer. Порядок событий фиксирован без пауз и таймеров.
type revokingWorkerWriter struct {
	gate      *serviceAdmission
	reject    bool
	delivered int
}

func (w *revokingWorkerWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	if !w.reject {
		w.delivered += int(mb.Len())
	}
	if err := w.gate.replace([]byte("v1\t0\t1\ttun\n-\t127.0.0.1/32\t-\t53")); err != nil {
		return err
	}
	if w.reject {
		return io.ErrClosedPipe
	}
	return nil
}

func TestWorkerOutboundCountAtRevocation(t *testing.T) {
	for _, transport := range []xnet.Network{xnet.Network_TCP, xnet.Network_UDP} {
		for _, mode := range []string{"accepted", "rejected", "revoked-before"} {
			t.Run(transport.String()+"/"+mode, func(t *testing.T) {
				h, ctx := workerOutboundFixture(t, workerEcho)
				dest := xnet.TCPDestination(xnet.LocalHostIP, 53)
				dest.Network = transport
				addr, err := workerEndpoint(dest)
				if err != nil {
					t.Fatal(err)
				}
				gate := &serviceAdmission{scope: "tun"}
				_, flow, err := gate.admit(serviceContext("tun-in"), dest)
				if err != nil || flow == nil {
					t.Fatal("нет допуска", err)
				}
				defer flow.abort()
				sink := &revokingWorkerWriter{gate: gate, reject: mode == "rejected"}
				writer := &serviceFlowWriter{Writer: sink, flow: flow}
				if mode == "revoked-before" {
					flow.abort()
				}
				payload := []byte{1, 2, 3}
				if transport == xnet.Network_TCP {
					s, e := h.mux.DialTCP(ctx, addr)
					if e != nil {
						t.Fatal(e)
					}
					defer s.Close()
					if _, e = s.Write(ctx, payload); e != nil {
						t.Fatal(e)
					}
					err = h.tcpDown(ctx, s, writer)
				} else {
					s, e := h.mux.DialUDP(ctx, addr)
					if e != nil {
						t.Fatal(e)
					}
					defer s.Close()
					if e = s.Send(ctx, payload); e != nil {
						t.Fatal(e)
					}
					err = h.udpDown(ctx, s, writer, dest)
				}
				if !errors.Is(err, errServiceAdmission) || !flow.revoked.Load() {
					t.Fatal("после отзыва передача не остановлена", err)
				}
				if err := writer.WriteMultiBuffer(buf.MultiBuffer{servicePacket(nil, 9)}); !errors.Is(err, errServiceAdmission) {
					t.Fatal("повторная запись после отзыва", err)
				}
				want := 0
				if mode == "accepted" {
					want = len(payload)
				}
				if sink.delivered != want || h.downlink.Value() != int64(want) {
					t.Fatalf("байтов принято %d, учтено %d, ожидалось %d", sink.delivered, h.downlink.Value(), want)
				}
			})
		}
	}
}
