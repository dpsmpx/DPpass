//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

func TestSupervisorRetainsListenersUntilCleanupSucceeds(t *testing.T) {
	control, stop := io.Pipe()
	defer stop.Close()
	output, receipt := io.Pipe()
	defer output.Close()
	defer receipt.Close()
	closed := make(chan struct{}, 1)
	finished := make(chan error, 1)
	removed := 0
	go func() {
		finished <- supervise(context.Background(), control, receipt, [][]string{{"ipv4"}}, func() error { return nil }, func() error {
			removed++
			select {
			case <-closed:
				t.Error("listener stopped before rules were removed")
			default:
			}
			if removed == 1 {
				return errors.New("fixture rules still installed")
			}
			return nil
		}, func() error { return nil }, func(ctx context.Context, _ []string, w io.Writer) error {
			if _, err := fmt.Fprintln(w, "ready"); err != nil {
				return err
			}
			<-ctx.Done()
			closed <- struct{}{}
			return nil
		})
	}()
	want := supervisedReady + "\n"
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(output, buf); err != nil || string(buf) != want {
		t.Fatalf("readiness = %q, %v", buf, err)
	}
	go func() { _, _ = io.Copy(io.Discard, output) }()
	_ = stop.Close()
	select {
	case err := <-finished:
		if err != nil || removed != 2 || len(closed) != 1 {
			t.Fatalf("shutdown: err=%v removals=%d listener exits=%d", err, removed, len(closed))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not complete after retry")
	}
}

func TestSupervisorDoesNotInstallUntilAllListenersReady(t *testing.T) {
	control, stop := io.Pipe()
	defer stop.Close()
	var output strings.Builder
	installed := false
	err := supervise(context.Background(), control, &output, [][]string{{"ipv4"}, {"ipv6"}}, func() error {
		installed = true
		return nil
	}, func() error { return nil }, func() error { return nil }, func(ctx context.Context, args []string, w io.Writer) error {
		if args[0] == "ipv6" {
			return errors.New("fixture IPv6 failure")
		}
		if _, err := fmt.Fprintln(w, "ready"); err != nil {
			return err
		}
		<-ctx.Done()
		return nil
	})
	if err == nil || installed || output.Len() != 0 {
		t.Fatalf("partial start: err=%v installed=%v output=%q", err, installed, output.String())
	}
}
