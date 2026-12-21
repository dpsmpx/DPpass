//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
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
		decision, err := planner.decide(tc.first, nil)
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
		decision, err := planner.decide(tc, nil)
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

func TestRootTCPPlannerUsesCurrentEpochRankingForFirstWrite(t *testing.T) {
	p := testTCPPlanner(t)
	j := newFixtureJournal(t)
	publish := func(generation int, mask string) {
		t.Helper()
		line := fmt.Sprintf("v2 %s %d WIFI %s\n", evidenceSession, generation, mask)
		if err := os.WriteFile(j.epochPath, []byte(line), 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(flow *observedFlow, first []byte, wantMethod string, parts int) {
		t.Helper()
		tail := []byte("next block")
		var w recordingWriter
		src := io.MultiReader(bytes.NewReader(first), bytes.NewReader(tail))
		if err := p.copy(context.Background(), &w, src, flow); err != nil {
			t.Fatal(err)
		}
		if got := flow.initial.Load(); got == nil || got.method != wantMethod {
			t.Fatalf("selected %+v, want %s", got, wantMethod)
		}
		if len(w.chunks) != parts+1 || !bytes.Equal(w.chunks[parts], tail) ||
			!bytes.Equal(bytes.Join(w.chunks[:parts], nil), first) {
			t.Fatalf("unexpected %s writes: %d", wantMethod, len(w.chunks))
		}
	}

	publish(1, "0")
	pending := j.begin()
	publish(1, "2") // same epoch: only HTTP changes
	check(pending, httpFixture, "pass", 1)
	check(j.begin(), tlsFixture(t), "split", 2)
	for i := 0; i < 6; i++ {
		check(j.begin(), httpFixture, "pass", 1)
	}
	check(j.begin(), httpFixture, "split", 2)
	pending.finish(context.Background(), 4096)
	snapshot := readSnapshot(t, j)
	if len(snapshot.Observations) != 1 || snapshot.Observations[0].Method != "pass" {
		t.Fatalf("same-epoch ranking lost the actual observation: %+v", snapshot.Observations)
	}

	stale := j.begin()
	publish(2, "0")
	check(stale, httpFixture, "pass", 1)
	stale.finish(context.Background(), 4096)
	if j.sequence != 1 {
		t.Fatal("a stale flow published evidence")
	}
	check(j.begin(), httpFixture, "split", 2)
	beforeMalformed := j.begin()
	publish(2, "02")
	if j.current().generation != 0 {
		t.Fatal("accepted an invalid rank mask")
	}
	check(beforeMalformed, httpFixture, "pass", 1)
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

func TestRootTCPPlannerExploresBothRankDirectionsIndependently(t *testing.T) {
	p := testTCPPlanner(t)
	j := newFixtureJournal(t)
	publish := func(generation int, mask uint8) {
		t.Helper()
		line := fmt.Sprintf("v2 %s %d WIFI %d\n", evidenceSession, generation, mask)
		if err := os.WriteFile(j.epochPath, []byte(line), 0600); err != nil {
			t.Fatal(err)
		}
	}
	hello := tlsFixture(t)
	check := func(first []byte, want string) {
		t.Helper()
		flow := j.begin()
		var w recordingWriter
		if err := p.copy(context.Background(), &w, bytes.NewReader(first), flow); err != nil {
			t.Fatal(err)
		}
		decision := flow.initial.Load()
		if decision == nil || decision.method != want || !bytes.Equal(bytes.Join(w.chunks, nil), first) {
			t.Fatalf("selected %+v, want %s; stream must be unchanged", decision, want)
		}
	}
	publish(1, 0)
	for n := 1; n <= 7; n++ {
		check(httpFixture, "split")
		check(hello, "split")
	}
	// A change to the HTTP preference cannot reset TLS exploration.
	publish(1, 2)
	check(httpFixture, "pass")
	check(hello, "pass")
	for n := 2; n <= 7; n++ {
		check(httpFixture, "pass")
	}
	check(httpFixture, "split")
	check(httpFixture, "pass")
	check(hello, "split")
	// New generation resets both counters; stale flow is neutral and
	// does not consume the first selection of the new generation.
	old := j.begin()
	publish(2, 0)
	if stale, err := p.decide(httpFixture, old); err != nil || stale.method != "pass" {
		t.Fatal("stale flow did not use the direct baseline")
	}
	for n := 1; n <= 7; n++ {
		check(httpFixture, "split")
		check(hello, "split")
	}
	check(httpFixture, "pass")
	check(hello, "pass")
	if policy := j.begin().autoPolicy(localdpi.QUIC); policy.Preferred != "pass" || policy.SampleAlternate {
		t.Fatal("unsupported transport did not fail safely")
	}
}
