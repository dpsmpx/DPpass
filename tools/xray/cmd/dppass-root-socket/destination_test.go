//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDecodeDestination(t *testing.T) {
	for _, fixture := range []struct {
		family   int
		size     int
		ipOffset int
		address  string
	}{
		{unix.AF_INET, unix.SizeofSockaddrInet4, 4, "192.0.2.20:443"},
		{unix.AF_INET6, unix.SizeofSockaddrInet6, 8, "[2001:db8::20]:80"},
	} {
		want := netip.MustParseAddrPort(fixture.address)
		raw := make([]byte, fixture.size)
		binary.NativeEndian.PutUint16(raw, uint16(fixture.family))
		binary.BigEndian.PutUint16(raw[2:], want.Port())
		copy(raw[fixture.ipOffset:], want.Addr().AsSlice())
		got, err := decodeDestination(raw, fixture.family)
		if err != nil || got != want || !allowedDestination(got) {
			t.Fatalf("%s: got %v, %v", fixture.address, got, err)
		}
		if _, err := decodeDestination(raw[:len(raw)-1], fixture.family); err == nil {
			t.Fatal("truncated address accepted")
		}
		binary.NativeEndian.PutUint16(raw, unix.AF_UNIX)
		if _, err := decodeDestination(raw, fixture.family); err == nil {
			t.Fatal("wrong address family accepted")
		}
	}
}

func TestScopedDestinationAndUnsafeTargetsRejected(t *testing.T) {
	raw := make([]byte, unix.SizeofSockaddrInet6)
	binary.NativeEndian.PutUint16(raw, unix.AF_INET6)
	binary.NativeEndian.PutUint32(raw[24:], 2)
	if _, err := decodeDestination(raw, unix.AF_INET6); err == nil {
		t.Fatal("scoped IPv6 accepted")
	}
	for _, text := range []string{
		"0.0.0.0:80", "127.0.0.1:443", "[::1]:443", "169.254.1.1:80",
		"224.0.0.1:80", "[fe80::1]:80", "[::ffff:192.0.2.20]:80",
		"192.0.2.20:0", "192.0.2.20:53",
	} {
		if allowedDestination(netip.MustParseAddrPort(text)) {
			t.Fatalf("unexpected destination %s", text)
		}
	}
}

func TestCommandAdmission(t *testing.T) {
	var output bytes.Buffer
	if err := run(context.Background(), []string{"--version"}, 1000, &output); err != nil ||
		output.String() != "dppass-root-socket/1\n" {
		t.Fatalf("version: %q, %v", output.String(), err)
	}
	output.Reset()
	for _, args := range [][]string{
		{"serve", "127.0.0.1:40529"}, {"serve", "127.0.0.1:40529", "tcp-plan"},
	} {
		if err := run(context.Background(), args, 1000, &output); err == nil || output.Len() != 0 {
			t.Fatal("unprivileged caller reached readiness")
		}
	}
	if err := run(context.Background(), []string{"serve", "127.0.0.1:40529", "unknown"}, 0, &output); err == nil ||
		output.Len() != 0 {
		t.Fatal("unknown TCP profile reached readiness")
	}
	for _, raw := range []string{"0.0.0.0:40529", "localhost:40529", "127.0.0.2:40529", "127.0.0.1:0", "[::]:40529"} {
		if _, _, err := listenerAddress(raw); err == nil {
			t.Fatalf("unsafe listener %s", raw)
		}
	}
	if network, _, err := listenerAddress("[::1]:40529"); err != nil || network != "tcp6" {
		t.Fatalf("IPv6 loopback: %s, %v", network, err)
	}
}
