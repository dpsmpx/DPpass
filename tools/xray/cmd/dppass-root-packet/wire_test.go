//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"reflect"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPacketHelperCommandAdmission(t *testing.T) {
	ctx := context.Background()
	var out bytes.Buffer
	if err := run(ctx, []string{"--version"}, 1000, nil, &out); err != nil || out.String() != "dppass-root-packet/1\n" {
		t.Fatalf("version: %q, %v", &out, err)
	}
	out.Reset()
	for _, args := range [][]string{
		nil, {"serve"}, {"serve", "0"}, {"serve", "65536"}, {"serve", "+3"}, {"serve", "03"},
		{"serve", " 3"}, {"serve", "1", "another"}, {"apply", "100"},
	} {
		if err := run(ctx, args, 0, nil, &out); err == nil || out.Len() != 0 {
			t.Fatalf("invalid command admitted: %v", args)
		}
	}
	if err := run(ctx, []string{"serve", "65535"}, 1000, nil, &out); err == nil || out.Len() != 0 {
		t.Fatal("unprivileged command admitted")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := run(cancelled, []string{"serve", "65535"}, 0, nil, &out); err != nil || out.Len() != 0 {
		t.Fatalf("cancelled command: %v, %q", err, &out)
	}
	if err := ready(&out); err != nil || out.String() != "ready 3 1=pass 2=pass 3=pass\n" {
		t.Fatalf("ROOT Packet contract: %q, %v", &out, err)
	}
}

func TestPacketConfigAndVerdictFollowKernelABI(t *testing.T) {
	bind := config(0x1234, 1, true, false)
	options := config(0x1234, 2, false, false)
	allow := verdict(nil, 0x1234, 0x89abcdef, nil)
	for _, tc := range []struct {
		buf      []byte
		kind     uint16
		flags    uint16
		sequence uint32
	}{
		{bind, 0x302, 5, 1}, {options, 0x302, 5, 2}, {allow, 0x301, 1, 0},
	} {
		if int(binary.NativeEndian.Uint32(tc.buf)) != len(tc.buf) ||
			binary.NativeEndian.Uint16(tc.buf[4:]) != tc.kind ||
			binary.NativeEndian.Uint16(tc.buf[6:]) != tc.flags ||
			binary.NativeEndian.Uint32(tc.buf[8:]) != tc.sequence ||
			!bytes.Equal(tc.buf[12:20], []byte{0, 0, 0, 0, 0, 0, 0x12, 0x34}) {
			t.Fatalf("unexpected netlink framing: %x", tc.buf)
		}
	}
	checkAttr := func(raw []byte, length, kind uint16, payload []byte) {
		t.Helper()
		if binary.NativeEndian.Uint16(raw) != length || binary.NativeEndian.Uint16(raw[2:]) != kind ||
			!bytes.Equal(raw[4:int(length)], payload) {
			t.Fatalf("unexpected attribute: %x", raw)
		}
	}
	if len(bind) != 28 || len(options) != 56 || len(allow) != 32 {
		t.Fatalf("unexpected wire sizes: %d, %d, %d", len(bind), len(options), len(allow))
	}
	checkAttr(bind[20:], 8, 1, []byte{1, 0, 0, 0})
	checkAttr(options[20:], 9, 2, []byte{0, 0, 0, 0, 1})
	checkAttr(options[32:], 8, 3, []byte{0, 0, 1, 0})
	checkAttr(options[40:], 8, 4, []byte{0, 0, 0, 1})
	checkAttr(options[48:], 8, 5, []byte{0, 0, 0, 1})
	checkAttr(allow[20:], 12, 2, []byte{0, 0, 0, 1, 0x89, 0xab, 0xcd, 0xef})
}

func packetFixture(queue uint16, family byte, id uint32) []byte {
	out := message(nil, nfqueuePacket, 0, queue, 0)
	out[unix.NLMSG_HDRLEN] = family
	hdr := binary.BigEndian.AppendUint32(nil, id)
	hdr = append(hdr, 0x08, 0, 3)
	return finishMessage(attribute(out, packetHeader, hdr))
}

func ackFixture(queue uint16, sequence uint32, code int32) []byte {
	request := config(queue, sequence, sequence == 1, false)
	ack := make([]byte, unix.NLMSG_HDRLEN)
	binary.NativeEndian.PutUint16(ack[4:], unix.NLMSG_ERROR)
	binary.NativeEndian.PutUint32(ack[8:], sequence)
	ack = binary.NativeEndian.AppendUint32(ack, uint32(code))
	return finishMessage(append(ack, request[:unix.NLMSG_HDRLEN]...))
}

func TestPacketProcessingConsumesBothFamiliesAndInterleavedAck(t *testing.T) {
	const queue = 1234
	before := packetFixture(queue, unix.AF_INET, 0)
	after := packetFixture(queue, unix.AF_INET6, 0x89abcdef)
	out := append(append(before, ackFixture(queue, 2, 0)...), after...)
	var accepted []uint32
	accept := func(packet queuedPacket) error { accepted = append(accepted, packet.id); return nil }
	if ack, err := process(out, queue, 2, accept); !ack || err != nil ||
		!reflect.DeepEqual(accepted, []uint32{0, 0x89abcdef}) {
		t.Fatalf("ack=%v err=%v accepted=%v", ack, err, accepted)
	}
	if ack, err := process(ackFixture(queue, 1, 0), queue, 2, accept); ack || err != nil {
		t.Fatalf("earlier receipt completed configuration: %v %v", ack, err)
	}
	if ack, err := process(ackFixture(queue, 2, -int32(unix.EBUSY)), queue, 2, accept); ack || !errors.Is(err, unix.EBUSY) {
		t.Fatalf("kernel rejection: %v %v", ack, err)
	}
	if _, err := process(after, queue, 0, func(queuedPacket) error { return io.ErrClosedPipe }); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("verdict failure: %v", err)
	}
}

func TestPacketProcessingRejectsMalformedQueueData(t *testing.T) {
	const queue = 1234
	good := packetFixture(queue, unix.AF_INET, 1)
	badVersion := bytes.Clone(good)
	badVersion[17] = 1
	badAttribute := bytes.Clone(good)
	binary.NativeEndian.PutUint16(badAttribute[20:], 0xffff)
	duplicate := finishMessage(append(bytes.Clone(good), good[20:]...))
	badAck := ackFixture(queue, 2, 0)
	binary.NativeEndian.PutUint32(badAck[28:], 1)
	for _, malformed := range [][]byte{
		good[:10], good[:len(good)-1], packetFixture(queue+1, unix.AF_INET, 1),
		packetFixture(queue, unix.AF_UNIX, 1), badVersion, badAttribute, duplicate, badAck,
		finishMessage(message(nil, nfqueuePacket, 0, queue, 0)),
		finishMessage(message(nil, unix.NLMSG_OVERRUN, 0, queue, 0)),
	} {
		if ack, err := process(malformed, queue, 2, func(queuedPacket) error {
			t.Errorf("malformed message produced a verdict: %x", malformed)
			return nil
		}); ack || err == nil {
			t.Fatalf("malformed message accepted: %x", malformed)
		}
	}
}

func TestQueueConfigurationWaitHonorsDeadline(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[0])
	defer unix.Close(pair[1])
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err = receive(ctx, pair[0], make([]byte, 128), 1234, 1, func(queuedPacket) error {
		t.Fatal("empty queue attempted a verdict")
		return nil
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("configuration without a receipt returned %v", err)
	}
}

func FuzzQueueMessages(f *testing.F) {
	const queue = 1234
	f.Add(packetFixture(queue, unix.AF_INET, 0xfefefefe))
	f.Add(packetFixture(queue, unix.AF_INET6, 0))
	f.Add(ackFixture(queue, 1, 0))
	f.Add([]byte{1, 0, 0, 0})
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = process(raw, queue, 1, func(queuedPacket) error { return nil })
	})
}
