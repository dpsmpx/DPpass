//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// Linux UAPI: netlink.h, netfilter/nfnetlink.h and nfnetlink_queue.h.
// Netlink framing uses native endian. Queue fields use network byte order.
const (
	nfqueuePacket  = 3<<8 | 0
	nfqueueVerdict = 3<<8 | 1
	nfqueueConfig  = 3<<8 | 2
	networkHeader  = 4
	attributeHead  = 4
	packetHeader   = 1
	verdictHeader  = 2
	configCommand  = 1
	configParams   = 2
	configMaxLen   = 3
	configMask     = 4
	configFlags    = 5
	bindQueue      = 1
	copyMetadata   = 1
	failOpen       = 1
	acceptPacket   = 1
	queueLimit     = 256
)

func message(buf []byte, kind, flags, queue uint16, sequence uint32) []byte {
	buf = append(buf, make([]byte, unix.NLMSG_HDRLEN+networkHeader)...)
	binary.NativeEndian.PutUint16(buf[4:], kind)
	binary.NativeEndian.PutUint16(buf[6:], flags)
	binary.NativeEndian.PutUint32(buf[8:], sequence)
	binary.BigEndian.PutUint16(buf[18:], queue)
	return buf
}

func attribute(buf []byte, kind uint16, value []byte) []byte {
	start := len(buf)
	length := attributeHead + len(value)
	buf = append(buf, make([]byte, aligned(length))...)
	binary.NativeEndian.PutUint16(buf[start:], uint16(length))
	binary.NativeEndian.PutUint16(buf[start+2:], kind)
	copy(buf[start+attributeHead:], value)
	return buf
}

func config(queue uint16, sequence uint32, bind bool) []byte {
	buf := message(nil, nfqueueConfig, unix.NLM_F_REQUEST|unix.NLM_F_ACK, queue, sequence)
	if bind {
		buf = attribute(buf, configCommand, []byte{bindQueue, 0, 0, 0})
	} else {
		buf = attribute(buf, configParams, []byte{0, 0, 0, 0, copyMetadata})
		buf = attribute(buf, configMaxLen, binary.BigEndian.AppendUint32(nil, queueLimit))
		buf = attribute(buf, configMask, binary.BigEndian.AppendUint32(nil, failOpen))
		buf = attribute(buf, configFlags, binary.BigEndian.AppendUint32(nil, failOpen))
	}
	return finishMessage(buf)
}

func verdict(buf []byte, queue uint16, id uint32) []byte {
	buf = message(buf, nfqueueVerdict, unix.NLM_F_REQUEST, queue, 0)
	var value [8]byte
	binary.BigEndian.PutUint32(value[:4], acceptPacket)
	binary.BigEndian.PutUint32(value[4:], id)
	return finishMessage(attribute(buf, verdictHeader, value[:]))
}

func finishMessage(buf []byte) []byte {
	binary.NativeEndian.PutUint32(buf, uint32(len(buf)))
	return buf
}

func aligned(length int) int { return (length + 3) &^ 3 }

// Inspect kernel headers only. The application never requests packet payload.
func packetID(raw []byte, queue uint16) (uint32, error) {
	if len(raw) < networkHeader || raw[1] != 0 ||
		(raw[0] != unix.AF_INET && raw[0] != unix.AF_INET6) ||
		binary.BigEndian.Uint16(raw[2:]) != queue {
		return 0, errors.New("unexpected NFQUEUE packet family or queue")
	}
	var id uint32
	found := false
	for raw = raw[networkHeader:]; len(raw) > 0; {
		if len(raw) < attributeHead {
			return 0, errors.New("short NFQUEUE attribute")
		}
		length := int(binary.NativeEndian.Uint16(raw))
		if length < attributeHead || aligned(length) > len(raw) {
			return 0, errors.New("invalid NFQUEUE attribute length")
		}
		if binary.NativeEndian.Uint16(raw[2:]) == packetHeader {
			if found || length != attributeHead+7 {
				return 0, errors.New("invalid NFQUEUE packet header")
			}
			found = true
			id = binary.BigEndian.Uint32(raw[attributeHead:])
		}
		raw = raw[aligned(length):]
	}
	if !found {
		return 0, errors.New("missing NFQUEUE packet header")
	}
	return id, nil
}

// Consume all messages in the datagram, including packets interleaved with a
// configuration receipt. Malformed or lost data terminates the queue owner.
func process(raw []byte, queue uint16, pending uint32, accept func(uint32) error) (bool, error) {
	ack := false
	for len(raw) != 0 {
		if len(raw) < unix.NLMSG_HDRLEN {
			return false, errors.New("short netlink message")
		}
		length := binary.NativeEndian.Uint32(raw)
		if length < unix.NLMSG_HDRLEN || length > uint32(len(raw)) || aligned(int(length)) > len(raw) {
			return false, errors.New("invalid netlink message length")
		}
		body := raw[unix.NLMSG_HDRLEN:length]
		switch binary.NativeEndian.Uint16(raw[4:]) {
		case nfqueuePacket:
			id, err := packetID(body, queue)
			if err != nil {
				return false, err
			}
			if err := accept(id); err != nil {
				return false, err
			}
		case unix.NLMSG_ERROR:
			if len(body) < 4+unix.NLMSG_HDRLEN {
				return false, errors.New("short netlink acknowledgement")
			}
			code := int32(binary.NativeEndian.Uint32(body))
			if code < -4095 || code > 0 {
				return false, errors.New("invalid netlink acknowledgement status")
			}
			if code != 0 {
				return false, fmt.Errorf("NFQUEUE request rejected: %w", unix.Errno(-code))
			}
			if pending != 0 && binary.NativeEndian.Uint32(raw[8:]) == pending {
				if ack || binary.NativeEndian.Uint32(body[12:]) != pending ||
					binary.NativeEndian.Uint16(body[8:]) != nfqueueConfig {
					return false, errors.New("invalid NFQUEUE configuration acknowledgement")
				}
				ack = true
			}
		case unix.NLMSG_NOOP:
		default:
			return false, errors.New("unexpected netlink message")
		}
		raw = raw[aligned(int(length)):]
	}
	return ack, nil
}
