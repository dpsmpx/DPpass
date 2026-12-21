//go:build linux || windows

package bridge

import (
	"sync/atomic"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
)

var transportSerial atomic.Uint64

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
		case "grpc", "splithttp", "websocket", "httpupgrade":
		default:
			continue
		}
		if stream.ProtocolName == "grpc" {
			stream.ProtocolName = managedGRPC
			for _, transport := range stream.TransportSettings {
				if transport.ProtocolName == "grpc" {
					transport.ProtocolName = managedGRPC
				}
			}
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
