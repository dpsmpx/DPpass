//go:build linux

package workerproc

import (
	"context"
	"errors"
	"io"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestProtectedWorkerFixture(t *testing.T) {
	if len(os.Args) < 2 || os.Args[len(os.Args)-1] != "protected-fixture" {
		return
	}
	f := os.NewFile(ProtectionFD, "worker-protection")
	client, err := NewProtectionClient(f)
	_ = f.Close()
	if err != nil {
		os.Exit(10)
	}
	defer client.Close()
	_, _ = io.WriteString(os.Stdout, Hello)
	kind, data, err := readMessage(os.Stdin)
	valid := err == nil && kind == configure && string(data) == "synthetic config"
	clear(data)
	if !valid {
		os.Exit(11)
	}
	for _, spec := range []struct{ family, kind int }{
		{syscall.AF_INET, syscall.SOCK_STREAM},
		{syscall.AF_INET, syscall.SOCK_DGRAM},
	} {
		fd, err := syscall.Socket(spec.family, spec.kind|syscall.SOCK_CLOEXEC, 0)
		if err != nil {
			os.Exit(12)
		}
		err = client.Protect(fd)
		_ = syscall.Close(fd)
		if err != nil {
			os.Exit(13)
		}
	}
	if writeMessage(os.Stdout, accepted, nil) != nil {
		os.Exit(14)
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
	os.Exit(0)
}

func protectedFixture(t *testing.T) *Supervisor {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(exe, []string{"-test.run=^TestProtectedWorkerFixture$", "--", "protected-fixture"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop(context.Background()) })
	return s
}

func TestProtectedLifecycleAndRestart(t *testing.T) {
	s := protectedFixture(t)
	var calls atomic.Int32
	protect := func(fd int) bool {
		calls.Add(1)
		return freshIPSocket(fd)
	}
	for i := int32(1); i <= 2; i++ {
		if err := s.StartProtected(context.Background(), []byte("synthetic config"), protect); err != nil {
			t.Fatal(err)
		}
		if !s.Running() || calls.Load() != 2*i {
			t.Fatal("configured protected worker not running")
		}
		if err := s.StartProtected(context.Background(), []byte("synthetic config"), protect); !errors.Is(err, ErrBusy) {
			t.Fatalf("duplicate protected launch: %v", err)
		}
		if i == 1 {
			// A worker with no traffic must not die on the request timeout.
			time.Sleep(protectionTimeout + 100*time.Millisecond)
			if !s.Running() {
				t.Fatal("idle protected worker stopped")
			}
		}
		if err := s.Stop(context.Background()); err != nil || s.Running() {
			t.Fatalf("protected stop: %v", err)
		}
	}
}

func TestProtectedStartupDenialRetiresWorker(t *testing.T) {
	s := protectedFixture(t)
	var calls atomic.Int32
	err := s.StartProtected(context.Background(), []byte("synthetic config"), func(int) bool {
		calls.Add(1)
		return false
	})
	if err == nil || s.Running() || calls.Load() != 1 {
		t.Fatalf("denied worker became ready: %v", err)
	}
	if err := s.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.StartProtected(context.Background(), []byte("synthetic config"), nil); !errors.Is(err, ErrProtection) {
		t.Fatal("missing protector accepted")
	}
	if err := s.StartProtected(context.Background(), []byte("synthetic config"), freshIPSocket); err != nil {
		t.Fatalf("restart after denial: %v", err)
	}
}
