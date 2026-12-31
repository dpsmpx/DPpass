//go:build linux

package workerproc

import (
	"context"
	"errors"
	"io"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestDataWorkerFixture(t *testing.T) {
	if len(os.Args) < 2 || os.Args[len(os.Args)-1] != "data-fixture" {
		return
	}
	pf := os.NewFile(ProtectionFD, "worker-protection")
	protect, err := NewProtectionClient(pf)
	_ = pf.Close()
	if err != nil {
		os.Exit(20)
	}
	defer protect.Close()
	df := os.NewFile(DataFD, "worker-data")
	data, err := OpenWorkerData(df)
	_ = df.Close()
	if err != nil {
		os.Exit(21)
	}
	defer data.Close()
	if _, err := io.WriteString(os.Stdout, Hello); err != nil {
		os.Exit(22)
	}
	kind, config, err := readMessage(os.Stdin)
	ok := err == nil && kind == configure && string(config) == "synthetic config"
	clear(config)
	if !ok {
		os.Exit(23)
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		os.Exit(24)
	}
	err = protect.Protect(fd)
	_ = syscall.Close(fd)
	if err != nil || writeMessage(os.Stdout, accepted, nil) != nil {
		os.Exit(25)
	}
	go func() { _, _ = io.Copy(io.Discard, os.Stdin); _ = data.Close() }()
	ctx := context.Background()
	for {
		f, err := data.Receive(ctx)
		if err != nil {
			os.Exit(0)
		}
		switch f.Kind {
		case OpenTCP, OpenUDP:
			f.Kind, f.Data = Opened, nil
		case TCPData, UDPData, FinishTCP, CloseFlow:
		default:
			os.Exit(26)
		}
		if data.Send(ctx, f) != nil {
			os.Exit(27)
		}
	}
}

func dataFixture(t *testing.T) *Supervisor {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(exe, []string{"-test.run=^TestDataWorkerFixture$", "--", "data-fixture"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop(context.Background()) })
	return s
}

func TestProtectedDataLifecycle(t *testing.T) {
	s := dataFixture(t)
	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		c, err := s.StartProtectedData(ctx, []byte("synthetic config"), freshIPSocket)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		for _, f := range []Frame{flowOpen(OpenTCP, 1), flowOpen(OpenUDP, 2), {TCPData, 1, []byte("synthetic")}, {UDPData, 2, nil}, {FinishTCP, 1, nil}, {CloseFlow, 1, nil}, {CloseFlow, 2, nil}} {
			if err := c.Send(ctx, f); err != nil {
				cancel()
				t.Fatal(err)
			}
			got, err := c.Receive(ctx)
			want := f.Kind
			if want == OpenTCP || want == OpenUDP {
				want, f.Data = Opened, nil
			}
			if err != nil || got.Kind != want || got.Flow != f.Flow || string(got.Data) != string(f.Data) {
				cancel()
				t.Fatal("data fixture mismatch", err)
			}
		}
		cancel()
		if err := s.Stop(context.Background()); err != nil || s.Running() {
			t.Fatal("stop failed", err)
		}
		if err := c.Send(context.Background(), flowOpen(OpenTCP, 3)); !errors.Is(err, ErrDataClosed) {
			t.Fatal("old generation still available", err)
		}
	}
}

func TestProtectedDataFailure(t *testing.T) {
	s := dataFixture(t)
	if c, err := s.StartProtectedData(context.Background(), []byte("synthetic config"), func(int) bool { return false }); err == nil || c != nil {
		t.Fatal("protection denial accepted")
	}
	if err := s.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	c, err := s.StartProtectedData(context.Background(), []byte("synthetic config"), freshIPSocket)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.StartProtectedData(context.Background(), []byte("synthetic config"), freshIPSocket); !errors.Is(err, ErrBusy) {
		t.Fatal("duplicate launch accepted", err)
	}
	if err := c.Send(context.Background(), Frame{TCPData, 1, []byte("synthetic")}); !errors.Is(err, ErrProtocol) {
		t.Fatal("invalid transition accepted", err)
	}
	if s.Running() {
		t.Fatal("invalid channel still healthy")
	}
	if err := s.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.StartProtectedData(context.Background(), []byte("synthetic config"), freshIPSocket); err != nil {
		t.Fatal("restart failed", err)
	}
}
