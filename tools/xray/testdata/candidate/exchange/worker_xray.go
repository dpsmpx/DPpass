//go:build linux

package bridge

import (
	"context"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
	"github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// Фабрика не хранит активное поколение. Обработчик получает канал
// только от явного запуска, в контексте собственного экземпляра.
func init() {
	registerOutbound(func() proto.Message { return new(wrapperspb.UInt64Value) },
		func(parent *outbound.Handler, _ proxyPolicy, msg proto.Message) (proxy.Outbound, error) {
			mux, _ := parent.Ctx.Value(workerInstanceKey{}).(*workerproc.ParentMux)
			if mux == nil || msg.(*wrapperspb.UInt64Value).Value != workerInstanceMarker {
				return nil, errWorkerInstance
			}
			select {
			case <-mux.Done():
				return nil, errWorkerInstance
			default:
			}
			return &workerOutbound{mux: mux, uplink: parent.UplinkCounter, downlink: parent.DownlinkCounter}, nil
		})
}

func (h *workerOutbound) Process(ctx context.Context, link *proxyLink) error {
	return h.process(ctx, link)
}

func newWorkerCore(ctx context.Context, cfg *core.Config, mux *workerproc.ParentMux) (*core.Instance, error) {
	if ctx == nil || ctx.Err() != nil || mux == nil {
		return nil, errWorkerInstance
	}
	select {
	case <-mux.Done():
		return nil, errWorkerInstance
	default:
	}
	bound, err := workerInstanceConfig(cfg)
	if err != nil {
		return nil, err
	}
	return newCandidateSession(context.WithValue(ctx, workerInstanceKey{}, mux), bound, false)
}
