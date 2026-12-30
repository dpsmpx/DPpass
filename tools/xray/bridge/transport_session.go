//go:build linux || windows

package bridge

import (
	"context"
	"sync/atomic"

	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

var transportSerial atomic.Uint64

type streamDial = func(context.Context, xnet.Destination, *internet.MemoryStreamConfig) (stat.Connection, error)

func useStreamDialer(stream *internet.StreamConfig, name string) {
	for _, transport := range stream.TransportSettings {
		if transport.GetUnifiedProtocolName() == stream.GetEffectiveProtocol() {
			transport.ProtocolName = name
		}
	}
	stream.ProtocolName = name
}

// Work on the validated, private copy before constructing the core.
// Client transport settings only: server inbounds are left intact.
func beginTransportSession(cfg *core.Config) error {
	id := transportSerial.Add(1)
	managed := false
	for _, out := range cfg.Outbound {
		if out.SenderSettings == nil {
			continue
		}
		msg, err := out.SenderSettings.GetInstance()
		if err != nil {
			return err
		}
		sender, ok := msg.(*proxyman.SenderConfig)
		if !ok || sender.StreamSettings == nil {
			continue
		}
		stream := sender.StreamSettings
		switch stream.GetEffectiveProtocol() {
		case "grpc", xhttpNetwork, "websocket", "httpupgrade", "hysteria", managedHTTPS:
		default:
			continue
		}
		if stream.ProtocolName == "grpc" {
			useStreamDialer(stream, managedGRPC)
		}
		if err := tagTransportSocket(stream, id); err != nil {
			return err
		}
		out.SenderSettings = serial.ToTypedMessage(sender)
		managed = true
	}
	if managed {
		activateTransportSession(id)
	}
	return nil
}
