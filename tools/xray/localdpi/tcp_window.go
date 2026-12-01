package localdpi

import (
	"encoding/binary"
	"errors"
)

// TCPWindowPacketLimit covers a base IPv6 header and the largest TCP header.
const TCPWindowPacketLimit = 100

type TCPWindowOptions struct {
	Window *uint16
	Scale  *uint8
}

// PlanTCPWindow implements the packet-local part of Zapret2 wsize for complete
// IPv4 and IPv6 SYN-ACKs with common options. A nil result selects pass.
// Window, when present, always plans a replacement as in Zapret2. Scale may
// only decrease an existing option. The input slice is never modified.
func PlanTCPWindow(packet []byte, options TCPWindowOptions) ([]byte, error) {
	if options.Window == nil && options.Scale == nil {
		return nil, errors.New("TCP window plan requires a window or scale")
	}
	if options.Scale != nil && *options.Scale > 14 {
		return nil, errors.New("TCP window scale must be in 0..14")
	}
	start := windowTCPOffset(packet)
	if start == 0 {
		return nil, nil
	}
	tcp := packet[start:]
	// Only SYN+ACK, with optional ECN flags and no application bytes.
	if int(tcp[12]>>4)*4 != len(tcp) || tcp[12]&0x0f != 0 || tcp[13]&0x3f != 0x12 ||
		windowTCPChecksum(packet, start) != 0 {
		return nil, nil
	}
	scaleIndex, valid := windowScaleOption(tcp)
	if !valid {
		return nil, nil
	}
	lowerScale := options.Scale != nil && scaleIndex != 0 && *options.Scale < tcp[scaleIndex]
	if options.Window == nil && !lowerScale {
		return nil, nil
	}

	out := append([]byte(nil), packet...)
	if options.Window != nil {
		binary.BigEndian.PutUint16(out[start+14:], *options.Window)
	}
	if lowerScale {
		out[start+scaleIndex] = *options.Scale
	}
	clear(out[start+16 : start+18])
	binary.BigEndian.PutUint16(out[start+16:], windowTCPChecksum(out, start))
	return out, nil
}

func windowTCPOffset(packet []byte) int {
	if len(packet) < 40 || len(packet) > TCPWindowPacketLimit {
		return 0
	}
	switch packet[0] >> 4 {
	case 4:
		if packet[0]&0x0f == 5 && packet[9] == 6 &&
			int(binary.BigEndian.Uint16(packet[2:])) == len(packet) &&
			binary.BigEndian.Uint16(packet[6:])&0xbfff == 0 && finishChecksum(checksumWords(0, packet[:20])) == 0 {
			return 20
		}
	case 6:
		if len(packet) >= 60 && packet[6] == 6 &&
			int(binary.BigEndian.Uint16(packet[4:])) == len(packet)-40 {
			return 40
		}
	}
	return 0
}

// A length-valid option alone is insufficient for a rewrite. Limit admission
// to the common SYN options whose layouts are known, excluding MD5 and TCP-AO.
func windowScaleOption(tcp []byte) (int, bool) {
	scale := 0
	for offset := 20; offset < len(tcp); {
		kind := tcp[offset]
		switch kind {
		case 0: // EOL must be followed by zero padding.
			for _, padding := range tcp[offset+1:] {
				if padding != 0 {
					return 0, false
				}
			}
			return scale, true
		case 1:
			offset++
			continue
		}

		var length int
		switch kind {
		case 2: // MSS
			length = 4
		case 3: // Window scale
			length = 3
		case 4: // SACK permitted
			length = 2
		case 8: // Timestamp
			length = 10
		default:
			return 0, false
		}
		if offset+length > len(tcp) || tcp[offset+1] != byte(length) {
			return 0, false
		}
		if kind == 3 {
			if scale != 0 || tcp[offset+2] > 14 {
				return 0, false
			}
			scale = offset + 2
		}
		offset += length
	}
	return scale, true
}

func windowTCPChecksum(packet []byte, start int) uint16 {
	// Protocol and transport length contribute the same words in both
	// pseudoheaders. IPv6 has two additional zero words for these inputs.
	sum := uint32(len(packet)-start) + 6
	if start == 20 {
		sum = checksumWords(sum, packet[12:20])
	} else {
		sum = checksumWords(sum, packet[8:40])
	}
	return finishChecksum(checksumWords(sum, packet[start:]))
}

func checksumWords(sum uint32, raw []byte) uint32 {
	for len(raw) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(raw))
		raw = raw[2:]
	}
	if len(raw) == 1 {
		sum += uint32(raw[0]) << 8
	}
	return sum
}

func finishChecksum(sum uint32) uint16 {
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
