//go:build linux

package workerproc

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

func TestProtectionChild(t *testing.T) {
	if len(os.Args) < 2 || os.Args[len(os.Args)-1] != "protection-fixture" {
		return
	}
	file := os.NewFile(3, "inherited-protection")
	client, err := NewProtectionClient(file)
	_ = file.Close()
	if err != nil {
		os.Exit(3)
	}
	defer client.Close()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		os.Exit(4)
	}
	defer syscall.Close(fd)
	if client.Protect(fd) != nil {
		os.Exit(5)
	}
}

func TestProtectionUsesActualSenderPID(t *testing.T) {
	for _, wrongPID := range []bool{false, true} {
		parent, file, err := ProtectionPair()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestProtectionChild$", "--", "protection-fixture")
		cmd.ExtraFiles = []*os.File{file}
		if err := cmd.Start(); err != nil {
			_ = file.Close()
			_ = parent.Close()
			t.Fatal(err)
		}
		_ = file.Close()
		pid := cmd.Process.Pid
		if wrongPID {
			pid = os.Getpid()
		}
		called := false
		err = ProtectOne(parent, pid, uint32(os.Getuid()), func(fd int) bool {
			called = true
			return freshIPSocket(fd)
		})
		_ = parent.Close()
		waitErr := cmd.Wait()
		if wrongPID {
			if !errors.Is(err, ErrProtection) || called || waitErr == nil {
				t.Fatal("foreign PID was not denied")
			}
		} else if err != nil || !called || waitErr != nil {
			t.Fatalf("valid child rejected: %v / %v", err, waitErr)
		}
	}
}

func TestProtectionDeniesBoundSocketAndCallbackFailure(t *testing.T) {
	for _, bound := range []bool{false, true} {
		parent, file, err := ProtectionPair()
		if err != nil {
			t.Fatal(err)
		}
		client, err := NewProtectionClient(file)
		_ = file.Close()
		if err != nil {
			_ = parent.Close()
			t.Fatal(err)
		}
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		if bound {
			if err := syscall.Bind(fd, &syscall.SockaddrInet4{}); err != nil {
				t.Fatal(err)
			}
		}
		result := make(chan error, 1)
		called := false
		go func() {
			result <- ProtectOne(parent, os.Getpid(), uint32(os.Getuid()), func(int) bool {
				called = true
				return false
			})
		}()
		if err := client.Protect(fd); !errors.Is(err, ErrProtection) {
			t.Fatal("expected denial")
		}
		if err := <-result; !errors.Is(err, ErrProtection) || called == bound {
			t.Fatal("unexpected callback or broker result")
		}
		if client.Protect(fd) != ErrProtection {
			t.Fatal("denied channel reused")
		}
		_ = syscall.Close(fd)
		client.Close()
		_ = parent.Close()
	}
}
