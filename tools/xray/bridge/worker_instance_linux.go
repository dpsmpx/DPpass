//go:build linux

package bridge

import (
	"context"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func init() {
	common.Must(common.RegisterConfig((*wrapperspb.UInt64Value)(nil),
		func(ctx context.Context, config interface{}) (interface{}, error) {
			mux, ok := ctx.Value(workerInstanceKey{}).(*workerproc.ParentMux)
			if !ok || mux == nil || config.(*wrapperspb.UInt64Value).Value != workerInstanceMarker {
				return nil, errWorkerInstance
			}
			select {
			case <-mux.Done():
				return nil, errWorkerInstance
			default:
			}
			inst := core.FromContext(ctx)
			if inst == nil {
				return nil, errWorkerInstance
			}
			sm, ok := inst.GetFeature(stats.ManagerType()).(stats.Manager)
			if !ok || sm == nil {
				return nil, errWorkerInstance
			}
			up, down := sm.GetCounter(uplinkCounter), sm.GetCounter(downlinkCounter)
			if up == nil || down == nil {
				return nil, errWorkerInstance
			}
			return &workerOutbound{mux: mux, uplink: up, downlink: down}, nil
		}))
}

// newWorkerCore is an internal integration boundary, not a public Start
// entry point. The caller must exclusively own the already protected
// generation and serialize Xray construction with the bridge mutex.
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
	inst, err := core.NewWithContext(context.WithValue(ctx, workerInstanceKey{}, mux), withConnTracking(bound))
	if err != nil {
		return inst, err
	}
	d, ok := inst.GetFeature(routing.DispatcherType()).(*trackingDispatcher)
	if !ok {
		return inst, errWorkerInstance
	}
	d.workerUDP = newWorkerUDPRouter(ctx, mux.Done())
	return inst, nil
}
