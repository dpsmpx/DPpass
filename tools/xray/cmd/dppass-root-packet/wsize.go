//go:build linux

package main

import (
	"errors"
	"io"
	"strconv"

	"github.com/dpsmpx/dppass/tools/xray/localdpi"
)

// Offline operation. The input is a single raw IP packet, without link-layer
// framing. Unknown inputs within the size bound pass through byte for byte.
func planWindow(args []string, input io.Reader, output io.Writer) error {
	if len(args) != 2 {
		return errors.New("usage: dppass-root-packet plan-wsize <window|-> <scale|->")
	}
	var options localdpi.TCPWindowOptions
	if args[0] != "-" {
		window, err := windowNumber(args[0], 65535)
		if err != nil {
			return err
		}
		options.Window = new(uint16(window))
	}
	if args[1] != "-" {
		scale, err := windowNumber(args[1], 14)
		if err != nil {
			return err
		}
		options.Scale = new(uint8(scale))
	}
	if options.Window == nil && options.Scale == nil {
		return errors.New("TCP window plan requires a window or scale")
	}
	raw, err := io.ReadAll(io.LimitReader(input, localdpi.TCPWindowPacketLimit+1))
	if err != nil {
		return err
	}
	if len(raw) == 0 || len(raw) > localdpi.TCPWindowPacketLimit {
		return errors.New("TCP window input must contain one packet of at most 100 bytes")
	}
	result, err := localdpi.PlanTCPWindow(raw, options)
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

func windowNumber(raw string, maximum uint64) (uint64, error) {
	value, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || value > maximum || strconv.FormatUint(value, 10) != raw {
		return 0, errors.New("invalid TCP window or scale")
	}
	return value, nil
}
