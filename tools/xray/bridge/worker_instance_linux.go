//go:build linux

package bridge

import (
	"context"
	"errors"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type workerInstanceKey struct{}

const workerInstanceMarker uint64 = 0x445050415353

var errWorkerInstance = errors.New("worker instance: missing or invalid explicit generation")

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

// workerInstanceConfig copies an already policy-checked config. Only an
// explicit blackhole placeholder can be replaced; an ordinary proxy must
// never silently change backend. JSON cannot select the internal marker.
// Sender settings are forbidden except the compiler's empty default.
func workerInstanceConfig(cfg *core.Config) (*core.Config, error) {
	if cfg == nil {
		return nil, errWorkerInstance
	}
	copyCfg := proto.Clone(cfg).(*core.Config)
	var selected *core.OutboundHandlerConfig
	for _, out := range copyCfg.Outbound {
		if out == nil {
			return nil, errWorkerInstance
		}
		if out.Tag != "proxy" {
			continue
		}
		if selected != nil || out.ProxySettings == nil ||
			out.ProxySettings.Type != "xray.proxy.blackhole.Config" ||
			(out.SenderSettings != nil && (out.SenderSettings.Type != "xray.app.proxyman.SenderConfig" || len(out.SenderSettings.Value) != 0)) {
			return nil, errWorkerInstance
		}
		selected = out
	}
	if selected == nil {
		return nil, errWorkerInstance
	}
	selected.ProxySettings = serial.ToTypedMessage(wrapperspb.UInt64(workerInstanceMarker))
	return copyCfg, nil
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
