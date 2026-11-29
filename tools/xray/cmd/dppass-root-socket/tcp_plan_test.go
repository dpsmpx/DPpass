//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/dpsmpx/dppass/tools/xray/localdpi"
)

var httpFixture = []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")

func testTCPPlanner(t *testing.T) *tcpPlanner {
	t.Helper()
	planner, err := newTCPPlanner(true)
	if err != nil {
		t.Fatal(err)
	}
	return planner
}

func tlsFixture(t *testing.T) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	defer client.Close()
	if err := server.SetReadDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = tls.Client(client, &tls.Config{ServerName: "example.com", MinVersion: tls.VersionTLS12}).Handshake()
	}()
	var header [5]byte
	if _, err := io.ReadFull(server, header[:]); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, binary.BigEndian.Uint16(header[3:5]))
	if _, err := io.ReadFull(server, body); err != nil {
		t.Fatal(err)
	}
	return append(header[:], body...)
}

func TestRootTCPPlannerAdmissionAndSelection(t *testing.T) {
	if _, err := newTCPPlanner(false); err == nil {
		t.Fatal("ROOT registration was authorized")
	}
	planner := testTCPPlanner(t)
	for _, tc := range []struct {
		transport localdpi.Transport
		first     []byte
		find      func([]byte) (int, int, bool)
	}{
		{localdpi.HTTP, httpFixture, localdpi.HTTPHostRange},
		{localdpi.TLS, tlsFixture(t), localdpi.SNIRange},
	} {
		if !slices.Equal(planner.candidates[tc.transport], []string{"split", "pass"}) {
			t.Fatalf("unexpected capabilities for %v", tc.transport)
		}
		if got := firstTransport(tc.first); got != tc.transport {
			t.Fatalf("transport = %v, want %v", got, tc.transport)
		}
		s, e, ok := tc.find(tc.first)
		if !ok {
			t.Fatal("fixture has no host")
		}
		decision, err := planner.decide(tc.first)
		if err != nil || decision != (firstDecision{tc.transport, "split", s + (e-s)/2}) {
			t.Fatalf("decision = %+v, %v", decision, err)
		}
	}
}

func TestRootTCPPlannerPassesUnrecognizedOrIncompleteFirstRead(t *testing.T) {
	planner := testTCPPlanner(t)
	hello := tlsFixture(t)
	for _, tc := range [][]byte{
		nil, []byte("SSH-2.0\r\n"), httpFixture[:len(httpFixture)-2], hello[:len(hello)-1],
		[]byte("GET / HTTP/1.1\r\nHost: a.example\r\nHOST: b.example\r\n\r\n"),
		append(bytes.Clone(httpFixture), make([]byte, 16*1024)...),
	} {
		decision, err := planner.decide(tc)
		if err != nil || decision != (firstDecision{}) {
			t.Fatalf("ineligible input of %d bytes: %+v, %v", len(tc), decision, err)
		}
	}
}

type recordingWriter struct {
	chunks [][]byte
}

func (w *recordingWriter) Write(b []byte) (int, error) {
	w.chunks = append(w.chunks, bytes.Clone(b))
	return len(b), nil
}

func TestRootTCPPlannerWritesFirstSplitOnceAndKeepsTail(t *testing.T) {
	tests := []struct {
		first []byte
		parts int
	}{
		{httpFixture, 2},
		{httpFixture[:7], 1},
	}
	for _, tc := range tests {
		planner := testTCPPlanner(t)
		tail := httpFixture
		if tc.parts == 1 {
			tail = httpFixture[len(tc.first):]
		}
		var w recordingWriter
		src := io.MultiReader(bytes.NewReader(tc.first), bytes.NewReader(tail))
		if err := planner.copy(context.Background(), &w, src, nil); err != nil {
			t.Fatal(err)
		}
		if len(w.chunks) != tc.parts+1 || !bytes.Equal(w.chunks[tc.parts], tail) ||
			!bytes.Equal(bytes.Join(w.chunks[:tc.parts], nil), tc.first) {
			t.Fatalf("unexpected writes: %q", w.chunks)
		}
	}
}

type shortWriter struct {
	failAt int
	calls  int
}

func (w *shortWriter) Write(b []byte) (int, error) {
	w.calls++
	if w.calls == w.failAt {
		return len(b) - 1, nil
	}
	return len(b), nil
}

func TestRootTCPPlannerDoesNotReplayAfterShortWriteOrCancellation(t *testing.T) {
	p := testTCPPlanner(t)
	for _, part := range []int{1, 2} {
		w := shortWriter{failAt: part}
		if err := p.copy(context.Background(), &w, bytes.NewReader(httpFixture), nil); !errors.Is(err, io.ErrShortWrite) ||
			w.calls != part {
			t.Fatalf("short write: %v, calls=%d", err, w.calls)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var cancelled recordingWriter
	if err := p.copy(ctx, &cancelled, bytes.NewReader(httpFixture), nil); !errors.Is(err, context.Canceled) || len(cancelled.chunks) != 0 {
		t.Fatalf("cancelled flow: %v, writes=%d", err, len(cancelled.chunks))
	}
}
