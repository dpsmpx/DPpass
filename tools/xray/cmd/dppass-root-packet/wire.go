//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/dpsmpx/dppass/tools/xray/localdpi"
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
	packetPayload  = 10
	packetCTInfo   = 12
	packetCapLen   = 13
	packetSKBInfo  = 14
	configCommand  = 1
	configParams   = 2
	configMaxLen   = 3
	configMask     = 4
	configFlags    = 5
	bindQueue      = 1
	copyMetadata   = 1
	copyPacket     = 2
	failOpen       = 1
	withConntrack  = 2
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

func config(queue uint16, sequence uint32, bind, capture bool) []byte {
	buf := message(nil, nfqueueConfig, unix.NLM_F_REQUEST|unix.NLM_F_ACK, queue, sequence)
	if bind {
		buf = attribute(buf, configCommand, []byte{bindQueue, 0, 0, 0})
	} else {
		params := [5]byte{0, 0, 0, 0, copyMetadata}
		flags := uint32(failOpen)
		if capture {
			binary.BigEndian.PutUint32(params[:4], localdpi.TCPWindowPacketLimit)
			params[4] = copyPacket
			flags |= withConntrack
		}
		buf = attribute(buf, configParams, params[:])
		buf = attribute(buf, configMaxLen, binary.BigEndian.AppendUint32(nil, queueLimit))
		buf = attribute(buf, configMask, binary.BigEndian.AppendUint32(nil, flags))
		buf = attribute(buf, configFlags, binary.BigEndian.AppendUint32(nil, flags))
	}
	return finishMessage(buf)
}

func verdict(buf []byte, queue uint16, id uint32, replacement []byte) []byte {
	buf = message(buf, nfqueueVerdict, unix.NLM_F_REQUEST, queue, 0)
	var value [8]byte
	binary.BigEndian.PutUint32(value[:4], acceptPacket)
	binary.BigEndian.PutUint32(value[4:], id)
	buf = attribute(buf, verdictHeader, value[:])
	if len(replacement) != 0 {
		buf = attribute(buf, packetPayload, replacement)
	}
	return finishMessage(buf)
}

func finishMessage(buf []byte) []byte {
	binary.NativeEndian.PutUint32(buf, uint32(len(buf)))
	return buf
}

func aligned(length int) int { return (length + 3) &^ 3 }

type queuedPacket struct {
	id             uint32
	family, hook   byte
	payload        []byte // Borrowed until the synchronous verdict is sent.
	conntrack      uint32
	captureLength  uint32
	skbInfo        uint32
	unsafeMetadata bool
}

func decodePacket(raw []byte, queue uint16) (queuedPacket, error) {
	var packet queuedPacket
	if len(raw) < networkHeader || raw[1] != 0 ||
		(raw[0] != unix.AF_INET && raw[0] != unix.AF_INET6) ||
		binary.BigEndian.Uint16(raw[2:]) != queue {
		return packet, errors.New("unexpected NFQUEUE packet family or queue")
	}
	packet.family = raw[0]
	found := false
	var seen uint16
	for raw = raw[networkHeader:]; len(raw) > 0; {
		if len(raw) < attributeHead {
			return packet, errors.New("short NFQUEUE attribute")
		}
		length := int(binary.NativeEndian.Uint16(raw))
		if length < attributeHead || aligned(length) > len(raw) {
			return packet, errors.New("invalid NFQUEUE attribute length")
		}
		kind := binary.NativeEndian.Uint16(raw[2:])
		value := raw[attributeHead:length]
		switch kind {
		case packetHeader:
			if found || length != attributeHead+7 {
				return packet, errors.New("invalid NFQUEUE packet header")
			}
			found = true
			packet.id = binary.BigEndian.Uint32(value)
			packet.hook = value[6]
		case packetPayload, packetCTInfo, packetCapLen, packetSKBInfo:
			mask := uint16(1) << kind
			if seen&mask != 0 {
				packet.unsafeMetadata = true
			}
			seen |= mask
			packet.readWindowMetadata(kind, value)
		}
		raw = raw[aligned(length):]
	}
	if !found {
		return packet, errors.New("missing NFQUEUE packet header")
	}
	return packet, nil
}

// Optional bad metadata vetoes mutation while retaining the packet ID for
// an ordinary accept. A corrupt netlink frame is still a transport error.
func (p *queuedPacket) readWindowMetadata(kind uint16, value []byte) {
	if kind == packetPayload {
		if len(value) > localdpi.TCPWindowPacketLimit {
			p.unsafeMetadata = true
		} else {
			p.payload = value
		}
		return
	}
	if len(value) != 4 {
		p.unsafeMetadata = true
		return
	}
	number := binary.BigEndian.Uint32(value)
	switch kind {
	case packetCTInfo:
		p.conntrack = number
	case packetCapLen:
		p.captureLength = number
		p.unsafeMetadata = p.unsafeMetadata || number == 0
	case packetSKBInfo:
		p.skbInfo = number
	}
}

// Consume all messages in the datagram, including packets interleaved with a
// configuration receipt. Malformed or lost data terminates the queue owner.
func process(raw []byte, queue uint16, pending uint32, accept func(queuedPacket) error) (bool, error) {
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
			packet, err := decodePacket(body, queue)
			if err != nil {
				return false, err
			}
			if err := accept(packet); err != nil {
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
