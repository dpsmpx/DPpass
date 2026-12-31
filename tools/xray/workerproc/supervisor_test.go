package workerproc

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"
)

// Runs only in the synthetic child, never a real backend or external server.
func TestWorkerFixture(t *testing.T) {
	mode := ""
	for i, arg := range os.Args {
		if arg == "--" && i+1 < len(os.Args) {
			mode = os.Args[i+1]
			break
		}
	}
	if mode == "" {
		return
	}
	switch mode {
	case "bad":
		_, _ = io.WriteString(os.Stdout, "DPWORKER/0\n")
	case "short":
		_, _ = io.WriteString(os.Stdout, "DP")
		os.Exit(0)
	case "silent":
	case "config-ok", "config-reject", "config-bad", "config-silent":
		_, _ = io.WriteString(os.Stdout, Hello)
		kind, payload, err := readMessage(os.Stdin)
		valid := err == nil && kind == configure && string(payload) == "synthetic config"
		clear(payload)
		if !valid || mode == "config-reject" {
			_ = writeMessage(os.Stdout, rejected, nil)
		} else if mode == "config-ok" {
			_ = writeMessage(os.Stdout, accepted, nil)
		} else if mode == "config-bad" {
			_, _ = os.Stdout.Write([]byte{2, 0, 0, 0, 1})
		}
	case "stubborn":
		_, _ = io.WriteString(os.Stdout, Hello)
		for {
			time.Sleep(time.Second)
		}
	default:
		_, _ = io.WriteString(os.Stdout, Hello)
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
	os.Exit(0)
}

func fixture(t *testing.T, mode string) *Supervisor {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(exe, []string{"-test.run=^TestWorkerFixture$", "--", mode})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.Stop(ctx)
	})
	return s
}

func TestLifecycleAndExclusiveOwner(t *testing.T) {
	s := fixture(t, "ready")
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !s.Running() {
		t.Fatal("worker disappeared after readiness")
	}
	if err := s.Start(context.Background()); !errors.Is(err, ErrBusy) {
		t.Fatalf("duplicate start: %v", err)
	}
	if err := s.Stop(context.Background()); err != nil || s.Running() {
		t.Fatalf("stop: %v", err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("restart: %v", err)
	}
}

func TestRejectMalformedAndShortHello(t *testing.T) {
	for _, mode := range []string{"bad", "short"} {
		t.Run(mode, func(t *testing.T) {
			s := fixture(t, mode)
			if err := s.Start(context.Background()); !errors.Is(err, ErrHandshake) {
				t.Fatalf("unexpected result: %v", err)
			}
			if err := s.Stop(context.Background()); err != nil {
				t.Fatalf("retire failed child: %v", err)
			}
		})
	}
}

func TestTimeoutAndForcedStop(t *testing.T) {
	s := fixture(t, "silent")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := s.Start(ctx); !errors.Is(err, ErrHandshake) {
		t.Fatalf("silent child: %v", err)
	}
	if err := s.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	stubborn := fixture(t, "stubborn")
	if err := stubborn.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	stopCtx, stopCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer stopCancel()
	err := stubborn.Stop(stopCtx)
	if err != nil && !errors.Is(err, ErrStop) {
		t.Fatal(err)
	}
	if err := stubborn.Stop(context.Background()); err != nil || stubborn.Running() {
		t.Fatalf("forced process retirement: %v", err)
	}
}

func TestRejectRelativeExecutable(t *testing.T) {
	if _, err := New("worker", nil); !errors.Is(err, ErrStart) {
		t.Fatalf("PATH search must be refused: %v", err)
	}
}

func TestConfiguredStartRequiresAck(t *testing.T) {
	s := fixture(t, "config-ok")
	if err := s.StartConfigured(context.Background(), []byte("synthetic config")); err != nil {
		t.Fatal(err)
	}
	if !s.Running() {
		t.Fatal("configured worker not running")
	}
	if err := s.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestConfiguredStartRejectsAndRetires(t *testing.T) {
	for _, mode := range []string{"config-reject", "config-bad", "config-silent"} {
		t.Run(mode, func(t *testing.T) {
			s := fixture(t, mode)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := s.StartConfigured(ctx, []byte("synthetic config")); !errors.Is(err, ErrConfig) {
				t.Fatalf("unexpected result: %v", err)
			}
			if s.Running() {
				t.Fatal("failed worker reported ready")
			}
			if err := s.Stop(context.Background()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestInvalidConfigSizeDoesNotStartChild(t *testing.T) {
	s := fixture(t, "config-ok")
	for _, data := range [][]byte{nil, make([]byte, maxConfigBytes+1)} {
		if err := s.StartConfigured(context.Background(), data); !errors.Is(err, ErrConfig) {
			t.Fatalf("invalid size: %v", err)
		}
		if s.Running() {
			t.Fatal("invalid configuration launched a worker")
		}
	}
}
