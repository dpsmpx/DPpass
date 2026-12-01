//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"io"
	"strconv"

	"github.com/dpsmpx/dppass/tools/xray/localdpi"
	"golang.org/x/sys/unix"
)

const windowReady = "ready 3 input=wsize"

// Offline operation. The input is a single raw IP packet, without link-layer
// framing. Unknown inputs within the size bound pass through byte for byte.
func planWindow(args []string, input io.Reader, output io.Writer) error {
	options, err := windowOptions(args)
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(input, localdpi.TCPWindowPacketLimit+1))
	if err != nil {
		return err
	}
	if len(raw) == 0 || len(raw) > localdpi.TCPWindowPacketLimit {
		return errors.New("TCP window input must contain one packet of at most 100 bytes")
	}
	result, err := localdpi.PlanTCPWindow(raw, *options)
	if err != nil {
		return err
	}
	if result == nil {
		result = raw
	}
	written, err := output.Write(result)
	if err == nil && written != len(result) {
		return io.ErrShortWrite
	}
	return err
}

func windowOptions(args []string) (*localdpi.TCPWindowOptions, error) {
	if len(args) != 2 || args[0] == "-" && args[1] == "-" {
		return nil, errors.New("specify a TCP window or a scale using <window|-> <scale|->")
	}
	options := &localdpi.TCPWindowOptions{}
	if args[0] != "-" {
		window, err := windowNumber(args[0], 65535)
		if err != nil {
			return nil, err
		}
		options.Window = new(uint16(window))
	}
	if args[1] != "-" {
		scale, err := windowNumber(args[1], 14)
		if err != nil {
			return nil, err
		}
		options.Scale = new(uint8(scale))
	}
	return options, nil
}

// Only the Linux INPUT hook and conntrack reply state can authorize a change.
// A short capture, incomplete checksum or aggregated skb always passes.
func (p queuedPacket) rewriteWindow(options *localdpi.TCPWindowOptions) ([]byte, error) {
	const (
		localIn          = 1 // NF_INET_LOCAL_IN
		establishedReply = 3 // IP_CT_ESTABLISHED_REPLY
		checksumNotReady = 1 << 0
		segmented        = 1 << 1
	)
	if options == nil || p.unsafeMetadata || p.hook != localIn || p.conntrack != establishedReply ||
		p.skbInfo&(checksumNotReady|segmented) != 0 ||
		p.captureLength != 0 && p.captureLength != uint32(len(p.payload)) {
		return nil, nil
	}
	version, offset := byte(4), 20
	if p.family == unix.AF_INET6 {
		version, offset = 6, 40
	}
	if len(p.payload) < offset+20 || p.payload[0]>>4 != version {
		return nil, nil
	}
	port := binary.BigEndian.Uint16(p.payload[offset:])
	if port != 80 && port != 443 {
		return nil, nil
	}
	return localdpi.PlanTCPWindow(p.payload, *options)
}

func windowNumber(raw string, maximum uint64) (uint64, error) {
	value, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || value > maximum || strconv.FormatUint(value, 10) != raw {
		return 0, errors.New("invalid TCP window or scale")
	}
	return value, nil
}
