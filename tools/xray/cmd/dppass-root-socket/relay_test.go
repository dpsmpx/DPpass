//go:build linux

package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/dpsmpx/dppass/tools/xray/localdpi"
)

const testTimeout = 3 * time.Second

var fixtureDestination = netip.MustParseAddrPort("192.0.2.20:443")

func loopback(t *testing.T) *net.TCPListener {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	if err := listener.SetDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	return listener
}

func dialFixture(ctx context.Context, listener *net.TCPListener) (*net.TCPConn, error) {
	dialer := net.Dialer{Timeout: testTimeout}
	conn, err := dialer.DialContext(ctx, "tcp4", listener.Addr().String())
	if err != nil {
		return nil, err
	}
	return conn.(*net.TCPConn), nil
}

func connect(t *testing.T, listener *net.TCPListener) *net.TCPConn {
	t.Helper()
	conn, err := dialFixture(context.Background(), listener)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return deadline(t, conn)
}

func accept(t *testing.T, listener *net.TCPListener) *net.TCPConn {
	t.Helper()
	conn, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return deadline(t, conn)
}

func deadline(t *testing.T, conn *net.TCPConn) *net.TCPConn {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func waitResult(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(testTimeout):
		t.Fatal("relay did not terminate")
		return nil
	}
}

func writeAndFinish(t *testing.T, conn *net.TCPConn, payload []byte) {
	t.Helper()
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
}

func readAll(t *testing.T, conn *net.TCPConn, want []byte) {
	t.Helper()
	got, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("read %d bytes, wanted %d: %v", len(got), len(want), err)
	}
}

func TestRelayHalfCloseAndCapacity(t *testing.T) {
	entrance, target := loopback(t), loopback(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	destinations := make(chan netip.AddrPort, 1)
	resolve := func(*net.TCPConn) (netip.AddrPort, error) { return fixtureDestination, nil }
	go func() {
		done <- serve(ctx, entrance, 1, resolve, func(ctx context.Context, addr netip.AddrPort) (*net.TCPConn, error) {
			destinations <- addr
			return dialFixture(ctx, target)
		}, nil, nil)
	}()
	client := connect(t, entrance)
	upstream := accept(t, target)
	if destination := <-destinations; destination != fixtureDestination {
		t.Fatalf("wrong destination %v", destination)
	}
	excess := connect(t, entrance)
	readAll(t, excess, nil)
	request := bytes.Repeat([]byte{1, 2, 3, 0}, 4096)
	writeAndFinish(t, client, request)
	readAll(t, upstream, request)
	response := []byte{0, 42, 0, 43}
	writeAndFinish(t, upstream, response)
	readAll(t, client, response)
	cancel()
	if err := waitResult(t, done); err != nil {
		t.Fatal(err)
	}
}

func TestRelayCancellationClosesBothSockets(t *testing.T) {
	entrance, target := loopback(t), loopback(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, entrance, 1,
			func(*net.TCPConn) (netip.AddrPort, error) { return fixtureDestination, nil },
			func(ctx context.Context, _ netip.AddrPort) (*net.TCPConn, error) { return dialFixture(ctx, target) }, nil, nil)
	}()
	client := connect(t, entrance)
	upstream := accept(t, target)
	cancel()
	if err := waitResult(t, done); err != nil {
		t.Fatal(err)
	}
	readAll(t, upstream, nil)
	readAll(t, client, nil)
}

func TestDirectLoopbackDoesNotOpenAnUpstream(t *testing.T) {
	entrance := loopback(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	dials := make(chan netip.AddrPort, 1)
	go func() {
		done <- serve(ctx, entrance, 1, originalDestination,
			func(_ context.Context, dest netip.AddrPort) (*net.TCPConn, error) {
				dials <- dest
				return nil, io.ErrClosedPipe
			}, nil, nil)
	}()
	direct := connect(t, entrance)
	readAll(t, direct, nil)
	cancel()
	if err := waitResult(t, done); err != nil {
		t.Fatal(err)
	}
	select {
	case addr := <-dials:
		t.Fatalf("non-redirected socket attempted to dial %s", addr)
	default:
	}
}

func TestPlannedRelayPreservesServerFirstAndHalfClose(t *testing.T) {
	entrance, target := loopback(t), loopback(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	planner := testTCPPlanner(t)
	go func() {
		done <- serve(ctx, entrance, 1,
			func(*net.TCPConn) (netip.AddrPort, error) { return fixtureDestination, nil },
			func(ctx context.Context, _ netip.AddrPort) (*net.TCPConn, error) { return dialFixture(ctx, target) },
			planner, nil)
	}()
	client := connect(t, entrance)
	upstream := accept(t, target)
	banner := []byte("server-first fixture")
	if _, err := upstream.Write(banner); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(banner))
	if _, err := io.ReadFull(client, got); err != nil || !bytes.Equal(got, banner) {
		t.Fatalf("server-first reply: %q, %v", got, err)
	}
	writeAndFinish(t, client, httpFixture)
	readAll(t, upstream, httpFixture)
	response := []byte("response after client half-close")
	writeAndFinish(t, upstream, response)
	readAll(t, client, response)
	cancel()
	if err := waitResult(t, done); err != nil {
		t.Fatal(err)
	}
}

func TestPlannedRelayReportsDeliveredPayloadBeforeConnectionCloses(t *testing.T) {
	entrance, target := loopback(t), loopback(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	journal := newFixtureJournal(t)
	setEpoch(t, journal, "1 WIFI\n")
	planner := testTCPPlanner(t)
	go func() {
		done <- serve(ctx, entrance, 1,
			func(*net.TCPConn) (netip.AddrPort, error) { return fixtureDestination, nil },
			func(ctx context.Context, _ netip.AddrPort) (*net.TCPConn, error) { return dialFixture(ctx, target) },
			planner, journal)
	}()
	client := connect(t, entrance)
	upstream := accept(t, target)
	// Keep the request side open. Wait for the first planned request to
	// arrive before sending the response. A test-only retry waits for the
	// journal, not for either socket to close.
	if _, err := client.Write(httpFixture); err != nil {
		t.Fatal(err)
	}
	request := make([]byte, len(httpFixture))
	if _, err := io.ReadFull(upstream, request); err != nil || !bytes.Equal(request, httpFixture) {
		t.Fatalf("request mismatch: %v", err)
	}
	// The original first-write contract can conservatively ignore a
	// response racing the final write. A second request byte proves the
	// planner has completed and entered ordinary relay.
	if _, err := client.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	var barrier [1]byte
	if _, err := io.ReadFull(upstream, barrier[:]); err != nil {
		t.Fatal(err)
	}
	response := bytes.Repeat([]byte{42}, localdpi.SocketPayloadEvidenceBytes)
	if _, err := upstream.Write(response); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(response))
	if _, err := io.ReadFull(client, got); err != nil || !bytes.Equal(got, response) {
		t.Fatalf("response mismatch: %v", err)
	}
	until := time.Now().Add(testTimeout)
	for {
		journal.mu.Lock()
		count := journal.sequence
		journal.mu.Unlock()
		if count == 1 {
			break
		}
		if time.Now().After(until) {
			t.Fatal("no live observation before close")
		}
		time.Sleep(time.Millisecond)
	}
	snapshot := readSnapshot(t, journal)
	if len(snapshot.Observations) != 1 || snapshot.Observations[0].Downstream != int64(len(response)) {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}
	writeAndFinish(t, client, []byte("tail"))
	readAll(t, upstream, []byte("tail"))
	writeAndFinish(t, upstream, []byte("reply tail"))
	readAll(t, client, []byte("reply tail"))
	cancel()
	if err := waitResult(t, done); err != nil {
		t.Fatal(err)
	}
	if journal.sequence != 1 {
		t.Fatal("close duplicated the live observation")
	}
}
