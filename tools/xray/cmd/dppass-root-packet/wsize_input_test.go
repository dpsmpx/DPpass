//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"golang.org/x/sys/unix"
)

func TestWindowListenerRequiresRootAndReportsDistinctReadiness(t *testing.T) {
	var out bytes.Buffer
	for _, args := range [][]string{
		{"serve-wsize", "46193", "4096", "2"},
		{"serve-wsize", "46193", "-", "15"},
		{"serve-wsize", "0", "4096", "2"},
	} {
		if err := run(context.Background(), args, 1000, nil, &out); err == nil || out.Len() != 0 {
			t.Fatalf("unprivileged window listener started: %v", args)
		}
	}
	if err := queueReady(&out, true); err != nil || out.String() != "ready 3 input=wsize\n" {
		t.Fatalf("unexpected receipt: %q, %v", &out, err)
	}
}

func TestWindowQueueRequestsBoundedPacketsAndConntrack(t *testing.T) {
	raw := config(46193, 2, false, true)
	if len(raw) != 56 || !bytes.Equal(raw[24:29], []byte{0, 0, 0, 100, 2}) ||
		binary.BigEndian.Uint32(raw[44:48]) != 3 || binary.BigEndian.Uint32(raw[52:56]) != 3 {
		t.Fatalf("unexpected packet capture config: %x", raw)
	}
}

func TestWindowMutationRequiresCompleteInputReply(t *testing.T) {
	const queue = 46193
	raw, _ := hex.DecodeString("4500002c0000400040064e95c0000201c633640201bbc00000000007000000096012faf0f2d0000001030307")
	want, _ := hex.DecodeString("4500002c0000400040064e95c0000201c633640201bbc000000000070000000960121000ddc6000001030302")
	options, err := windowOptions([]string{"4096", "2"})
	if err != nil {
		t.Fatal(err)
	}
	makePacket := func(hook byte, family byte, ct []byte, extra func([]byte) []byte) []byte {
		packet := packetFixture(queue, family, 1)
		packet[30] = hook
		if ct != nil {
			packet = attribute(packet, 12, ct)
		}
		packet = attribute(packet, 10, raw)
		if extra != nil {
			packet = extra(packet)
		}
		return finishMessage(packet)
	}
	reply := []byte{0, 0, 0, 3}
	for _, tc := range []struct {
		name   string
		msg    []byte
		change bool
	}{
		{"complete input reply", makePacket(1, unix.AF_INET, reply, nil), true},
		{"output", makePacket(3, unix.AF_INET, reply, nil), false},
		{"original direction", makePacket(1, unix.AF_INET, []byte{0, 0, 0, 0}, nil), false},
		{"untracked", makePacket(1, unix.AF_INET, nil, nil), false},
		{"invalid direction attribute", makePacket(1, unix.AF_INET, reply[:3], nil), false},
		{"family disagreement", makePacket(1, unix.AF_INET6, reply, nil), false},
		{"truncated", makePacket(1, unix.AF_INET, reply, func(buf []byte) []byte {
			return attribute(buf, 13, []byte{0, 0, 0, 45})
		}), false},
		{"checksum in progress", makePacket(1, unix.AF_INET, reply, func(buf []byte) []byte {
			return attribute(buf, 14, []byte{0, 0, 0, 1})
		}), false},
		{"GSO", makePacket(1, unix.AF_INET, reply, func(buf []byte) []byte {
			return attribute(buf, 14, []byte{0, 0, 0, 2})
		}), false},
		{"duplicate capture", makePacket(1, unix.AF_INET, reply, func(buf []byte) []byte {
			return attribute(buf, 10, raw)
		}), false},
		{"duplicate conntrack", makePacket(1, unix.AF_INET, reply, func(buf []byte) []byte {
			return attribute(buf, 12, reply)
		}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := bytes.Clone(tc.msg)
			calls := 0
			ack, err := process(tc.msg, queue, 0, func(packet queuedPacket) error {
				calls++
				if packet.id != 1 {
					t.Fatalf("incorrect packet identity: %d", packet.id)
				}
				next, err := packet.rewriteWindow(options)
				if err != nil || (tc.change && !bytes.Equal(next, want)) || (!tc.change && next != nil) {
					t.Fatalf("unexpected replacement: %x, %v", next, err)
				}
				verdict := verdict(nil, queue, packet.id, next)
				if tc.change {
					if binary.NativeEndian.Uint16(verdict[34:]) != 10 || !bytes.Equal(verdict[36:], want) {
						t.Fatalf("unexpected wire replacement: %x", verdict)
					}
				} else if len(verdict) != 32 {
					t.Fatalf("ordinary accept included payload: %x", verdict)
				}
				return nil
			})
			if err != nil || ack || calls != 1 || !bytes.Equal(tc.msg, before) {
				t.Fatalf("unexpected datagram processing: ack %v, calls %d, error %v", ack, calls, err)
			}
		})
	}
}
