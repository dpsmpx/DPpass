//go:build linux

package bridge

import (
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
)

func init() {
	common.Must(internet.RegisterProtocolConfigCreator(managedXHTTP, func() interface{} { return &splithttp.Config{} }))
	common.Must(internet.RegisterTransportDialer(managedXHTTP, guardStreamDial(splithttp.Dial)))
}
