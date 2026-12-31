//go:build linux

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	vnet "github.com/v2fly/v2ray-core/v5/common/net"
	"github.com/v2fly/v2ray-core/v5/dppass-workerproc"
)

const fixture = `{"address":"192.0.2.1","port":443,"id":"00000000-0000-4000-8000-000000000001","server_name":"example.test","cipher":"aes-128-gcm"}`

func TestCandidateConfigRejectsUnsupportedFields(t *testing.T) {
	if _, err := parseConfig([]byte(fixture)); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{
		strings.Replace(fixture, "192.0.2.1", "example.test", 1),
		strings.Replace(fixture, "example.test", "*.example.test", 1),
		strings.Replace(fixture, "aes-128-gcm", "none", 1),
		strings.Replace(fixture, "443", "0", 1),
		strings.Replace(fixture, "000000000001", "00000000000g", 1),
		fixture[:len(fixture)-1] + `,"allowInsecure":true}`,
		fixture[:len(fixture)-1] + `,"port":444}`,
		fixture + "{}",
	} {
		if _, err := parseConfig([]byte(value)); !errors.Is(err, errConfig) {
			t.Fatal("unsupported configuration accepted")
		}
	}
}

func TestRealCoreStartsInProtectedChild(t *testing.T) {
	exe := os.Getenv("DPPASS_V2FLY_WORKER")
	if exe == "" {
		t.Fatal("candidate binary not provided")
	}
	s, err := workerproc.New(exe, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop(context.Background()) })
	// Starting an instance is not a network health check. Reject any socket
	// opened during startup: there must be no listeners or eager DNS.
	var calls atomic.Int32
	if err := s.StartProtected(context.Background(), []byte(fixture), func(int) bool {
		calls.Add(1)
		return false
	}); err != nil || !s.Running() || calls.Load() != 0 {
		t.Fatalf("real V2Fly core startup: %v", err)
	}
	if err := s.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.StartProtected(context.Background(), []byte("{}"), func(int) bool { return false }); err == nil || s.Running() {
		t.Fatal("invalid configuration reached ready state")
	}
}

func TestAlternativeDialerDeniesBeforeConnect(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127,0,0,1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	bound := listener.Addr().(*net.TCPAddr).AddrPort()
	endpoint := netip.AddrPortFrom(bound.Addr().Unmap(), bound.Port())
	dest := vnet.TCPDestination(vnet.IPAddress(endpoint.Addr().AsSlice()), vnet.Port(endpoint.Port()))
	var calls atomic.Int32
	d := protectedDialer{endpoint, func(int) error { calls.Add(1); return errDial }}
	if conn, err := d.Dial(context.Background(), nil, dest, nil); err == nil {
		conn.Close()
		t.Fatal("unprotected connection succeeded")
	}
	if calls.Load() != 1 {
		t.Fatal("socket protection was not consulted")
	}
	_ = listener.SetDeadline(time.Now().Add(100*time.Millisecond))
	if conn, err := listener.Accept(); err == nil {
		conn.Close()
		t.Fatal("socket connected before protection")
	}
	d.protect = func(int) error { calls.Add(1); return nil }
	conn, err := d.Dial(context.Background(), nil, dest, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if calls.Load() != 2 {
		t.Fatal("successful socket did not consult protection")
	}
	d.endpoint = netip.AddrPortFrom(endpoint.Addr(), 1)
	if conn, err := d.Dial(context.Background(), nil, dest, nil); err == nil {
		conn.Close()
		t.Fatal("foreign destination accepted")
	}
	if calls.Load() != 2 {
		t.Fatal("foreign destination opened a socket")
	}
}
