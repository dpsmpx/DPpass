//go:build linux

package bridge

import (
	"errors"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type workerInstanceKey struct{}

const workerInstanceMarker uint64 = 0x445050415353

var errWorkerInstance = errors.New("worker instance: missing or invalid explicit generation")

// workerInstanceConfig copies an already policy-checked config. Only an
// explicit blackhole placeholder can be replaced; an ordinary proxy must
// never silently change backend. JSON cannot select the internal marker.
// Sender settings are forbidden except the compiler's empty default.
func workerInstanceConfig(cfg *core.Config) (*core.Config, error) {
	if cfg == nil {
		return nil, errWorkerInstance
	}
	block, err := new(conf.BlackholeConfig).Build()
	if err != nil {
		return nil, errWorkerInstance
	}
	expected := serial.ToTypedMessage(block)
	emptySender := serial.ToTypedMessage(new(proxyman.SenderConfig))
	copyCfg := proto.Clone(cfg).(*core.Config)
	var selected *core.OutboundHandlerConfig
	for _, out := range copyCfg.Outbound {
		if out == nil {
			return nil, errWorkerInstance
		}
		if out.Tag != "proxy" {
			continue
		}
		if selected != nil || !proto.Equal(out.ProxySettings, expected) ||
			(out.SenderSettings != nil && !proto.Equal(out.SenderSettings, emptySender)) {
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
