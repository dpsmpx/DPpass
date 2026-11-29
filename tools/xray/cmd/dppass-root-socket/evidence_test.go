//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dpsmpx/dppass/tools/xray/localdpi"
	"golang.org/x/sys/unix"
)

const evidenceSession = "0123456789abcdef0123456789abcdef"

func newFixtureJournal(t *testing.T) *evidenceJournal {
	t.Helper()
	dir := t.TempDir()
	j, err := newEvidenceJournal(filepath.Join(dir, "epoch"), evidenceSession,
		filepath.Join(dir, "evidence.json"), testTCPPlanner(t).capabilities)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func setEpoch(t *testing.T, j *evidenceJournal, value string) {
	t.Helper()
	if err := os.WriteFile(j.epochPath, []byte("v1 "+evidenceSession+" "+value), 0600); err != nil {
		t.Fatal(err)
	}
}

func readSnapshot(t *testing.T, j *evidenceJournal) evidenceSnapshot {
	t.Helper()
	if err := j.publish(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(j.snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(j.snapshotPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("invalid private snapshot mode: %v, %v", info, err)
	}
	var snapshot evidenceSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestEvidenceEpochRequiresExactRegularSessionRecord(t *testing.T) {
	j := newFixtureJournal(t)
	for _, bad := range []string{"0 WIFI\n", "01 WIFI\n", "+1 WIFI\n", "1 wifi\n", "1 NONE\n",
		"1 WIFI", "1 WIFI\n\n", "1 WIFI\nmore", strings.Repeat("9", 100) + " WIFI\n"} {
		setEpoch(t, j, bad)
		if j.current().generation != 0 {
			t.Fatalf("unexpected admission for %q", bad)
		}
	}
	setEpoch(t, j, "1 WIFI\n")
	if j.current().generation == 0 {
		t.Fatal("valid record rejected")
	}
	sibling := j.epochPath + ".original"
	if err := os.Rename(j.epochPath, sibling); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sibling, j.epochPath); err != nil {
		t.Fatal(err)
	}
	if j.current().generation != 0 {
		t.Fatal("epoch symlink accepted")
	}
}

func TestEvidenceJournalKeepsBoundedCurrentGeneration(t *testing.T) {
	j := newFixtureJournal(t)
	setEpoch(t, j, "1 WIFI\n")
	old := j.begin()
	if old == nil {
		t.Fatal("missing flow epoch")
	}
	decision := firstDecision{localdpi.HTTP, "split", 8}
	// Invalid method/transport combinations cannot turn bytes into evidence.
	j.record(old.epoch, firstDecision{localdpi.QUIC, "split", 8}, 1)
	j.record(old.epoch, decision, 0)
	for n := 1; n <= maxObservations+4; n++ {
		j.record(old.epoch, decision, int64(n))
	}
	a := readSnapshot(t, j)
	if a.Executor != localdpi.RootSocket || a.Generation != 1 || a.Version != 2 ||
		a.Network != "WIFI" || a.Session != evidenceSession || len(a.Observations) != maxObservations ||
		a.Observations[0] != (observation{5, localdpi.HTTP, "split", 5, false}) {
		t.Fatalf("unexpected bounded snapshot: %+v", a)
	}
	setEpoch(t, j, "2 MOBILE\n")
	if err := j.publish(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(j.snapshotPath); !os.IsNotExist(err) {
		t.Fatalf("previous network snapshot was not retired: %v", err)
	}
	old.applied(decision)
	old.finish(context.Background(), 999)
	next := j.begin()
	if next == nil {
		t.Fatal("missing next flow epoch")
	}
	next.applied(decision)
	next.finish(context.Background(), 77)
	b := readSnapshot(t, j)
	if b.Generation != 2 || b.Network != "MOBILE" || len(b.Observations) != 1 ||
		b.Observations[0] != (observation{maxObservations + 5, localdpi.HTTP, "split", 77, false}) {
		t.Fatalf("unexpected next-generation snapshot: %+v", b)
	}
}

func TestEvidenceRequiresAppliedWriteAndReplyAfterIt(t *testing.T) {
	j := newFixtureJournal(t)
	setEpoch(t, j, "7 OTHER\n")
	ctx := context.Background()
	flow := j.begin()
	flow.finish(ctx, 100) // checked plan absent or initial write failed
	early := j.begin()
	if _, err := io.Copy(io.Discard, observedReply{bytes.NewBufferString("banner"), early}); err != nil {
		t.Fatal(err)
	}
	early.applied(firstDecision{localdpi.HTTP, "split", 8})
	early.finish(ctx, 100)
	cancelled, cancel := context.WithCancel(ctx)
	flow.applied(firstDecision{localdpi.HTTP, "split", 8})
	cancel()
	flow.finish(cancelled, 100)
	flow.finish(ctx, 0)
	if j.sequence != 0 {
		t.Fatalf("neutral events entered the journal: %d", j.sequence)
	}
	// The real planner publishes the method only after both writes.
	confirmed := j.begin()
	if err := testTCPPlanner(t).copy(ctx, io.Discard, bytes.NewReader(httpFixture), confirmed); err != nil {
		t.Fatal(err)
	}
	count, err := io.Copy(io.Discard, observedReply{bytes.NewBufferString("response"), confirmed})
	if err != nil {
		t.Fatal(err)
	}
	confirmed.finish(ctx, count)
	if got := readSnapshot(t, j).Observations; len(got) != 1 || got[0].Downstream != count {
		t.Fatalf("missing confirmed observation: %+v", got)
	}
}

func TestLiveDeliveryReportsOnlyOnceAtSharedThreshold(t *testing.T) {
	j := newFixtureJournal(t)
	setEpoch(t, j, "1 WIFI\n")
	ctx := context.Background()
	flow := j.begin()
	flow.applied(firstDecision{localdpi.HTTP, "split", 8})
	writer := &observedDelivery{Writer: io.Discard, ctx: ctx, flow: flow}
	half := make([]byte, localdpi.SocketPayloadEvidenceBytes/2)
	if _, err := writer.Write(half); err != nil {
		t.Fatal(err)
	}
	if j.sequence != 0 {
		t.Fatal("short live response entered the journal")
	}
	if _, err := writer.Write(half); err != nil {
		t.Fatal(err)
	}
	got := readSnapshot(t, j).Observations
	if len(got) != 1 || got[0].Downstream != localdpi.SocketPayloadEvidenceBytes {
		t.Fatalf("live observation: %+v", got)
	}
	if _, err := writer.Write(half); err != nil {
		t.Fatal(err)
	}
	flow.finish(ctx, 3*int64(len(half)))
	if j.sequence != 1 {
		t.Fatal("live and final observations were both recorded")
	}
}

func TestLiveDeliveryRejectsNeutralAndFailedEvents(t *testing.T) {
	for _, scenario := range []string{"early", "unapplied", "stale", "cancelled", "short-write"} {
		t.Run(scenario, func(t *testing.T) {
			j := newFixtureJournal(t)
			setEpoch(t, j, "1 WIFI\n")
			flow := j.begin()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var dest io.Writer = io.Discard
			if scenario == "early" {
				if _, err := io.Copy(io.Discard, observedReply{bytes.NewBufferString("banner"), flow}); err != nil {
					t.Fatal(err)
				}
			}
			if scenario != "unapplied" && scenario != "late-apply" {
				flow.applied(firstDecision{localdpi.HTTP, "split", 8})
			}
			switch scenario {
			case "stale":
				setEpoch(t, j, "2 MOBILE\n")
			case "cancelled":
				cancel()
			case "short-write":
				dest = &shortWriter{failAt: 1}
			}
			writer := &observedDelivery{Writer: dest, ctx: ctx, flow: flow}
			_, _ = writer.Write(make([]byte, localdpi.SocketPayloadEvidenceBytes))
			if j.sequence != 0 {
				t.Fatal("unconfirmed live observation")
			}
		})
	}
}

type evidenceErrorReader struct { err error }
func (r evidenceErrorReader) Read([]byte) (int, error) { return 0, r.err }

func TestFirstReplyTimeoutEvidenceRequiresActualUpstreamRead(t *testing.T) {
	for _, scenario := range []string{"timeout", "eof", "reset", "cancelled", "unapplied", "late-apply", "reply", "stale", "writer"} {
		t.Run(scenario, func(t *testing.T) {
			j := newFixtureJournal(t)
			setEpoch(t, j, "1 WIFI\n")
			flow := j.begin()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if scenario != "unapplied" {
				flow.applied(firstDecision{localdpi.HTTP, "split", 8})
			}
			if scenario == "cancelled" { cancel() }
			if scenario == "stale" { setEpoch(t, j, "2 MOBILE\n") }
			if scenario == "reply" {
				_, _ = io.Copy(io.Discard, observedReply{bytes.NewBufferString("response"), flow})
			}
			var failure error = unix.ETIMEDOUT
			switch scenario {
			case "eof": failure = io.EOF
			case "reset": failure = unix.ECONNRESET
			}
			if scenario != "writer" {
				_, _ = io.Copy(io.Discard, observedReply{evidenceErrorReader{failure}, flow})
			}
			if scenario == "late-apply" {
				flow.applied(firstDecision{localdpi.HTTP, "split", 8})
			}
			flow.finishTimeout(ctx)
			flow.finishTimeout(ctx)
			if scenario == "timeout" {
				got := readSnapshot(t, j)
				if got.Version != 2 || len(got.Observations) != 1 ||
					got.Observations[0] != (observation{1, localdpi.HTTP, "split", 0, true}) {
					t.Fatalf("timeout observation: %+v", got)
				}
			} else if j.sequence != 0 {
				t.Fatal("neutral event counted as timeout")
			}
		})
	}
}
