//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

const lifecycleFD = 9
const supervisedReady = "dppass-root-socket-supervised/1 ready"
const supervisedStopping = "dppass-root-socket-supervised/1 stopping"

// The signed app provides fixed rule scripts under the shared lifecycle
// lock. The pipe accepts only shutdown, never shell commands or PIDs.
func runSupervisor(ctx context.Context, args []string, uid int, control io.Reader, stdout io.Writer) error {
	if uid != 0 || (len(args) != 5 && len(args) != 9) || (args[0] != "ipv4" && args[0] != "dual") ||
		(args[1] != "plain" && args[1] != "auto") || (args[1] == "auto") != (len(args) == 9) {
		return errors.New("invalid ROOT Socket supervisor arguments")
	}
	var lock syscall.Stat_t
	if err := syscall.Fstat(lifecycleFD, &lock); err != nil || lock.Uid != 0 ||
		lock.Mode&syscall.S_IFMT != syscall.S_IFREG || lock.Mode&022 != 0 {
		return errors.New("ROOT Socket supervisor requires a private lifecycle lock")
	}
	if err := syscall.Flock(lifecycleFD, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("ROOT Socket lifecycle lock not held")
	}
	syscall.CloseOnExec(lifecycleFD)
	// Losing Android's output pipe must still run our rule cleanup.
	signal.Ignore(syscall.SIGPIPE)
	listeners := [][]string{{"serve", "127.0.0.1:40530"}}
	if args[0] == "dual" {
		listeners = append(listeners, []string{"serve", "[::1]:40530"})
	}
	if args[1] == "auto" {
		for i := range listeners {
			listeners[i] = append(listeners[i], "tcp-plan", args[5], args[6], args[7+i])
		}
	}
	rules := func(script string) func() error {
		return func() error { return exec.Command("/system/bin/sh", "-c", script).Run() }
	}
	return supervise(ctx, control, stdout, listeners, rules(args[2]), rules(args[3]), rules(args[4]), func(ctx context.Context, args []string, ready io.Writer) error {
		return run(ctx, args, uid, ready)
	})
}

type listenerReady chan struct{}

func (ready listenerReady) Write(p []byte) (int, error) {
	if strings.TrimSpace(string(p)) != "ready" {
		return 0, errors.New("invalid ROOT Socket listener receipt")
	}
	close(ready)
	return len(p), nil
}

func supervise(parent context.Context, control io.Reader, stdout io.Writer, listeners [][]string, install, cleanup, finish func() error,
	serve func(context.Context, []string, io.Writer) error,
) error {
	stopping, requestStop := context.WithCancel(parent)
	defer requestStop()
	go func() {
		var b [1]byte
		_, _ = control.Read(b[:])
		requestStop() // EOF, input or a broken control pipe all end the lease.
	}()
	// An interrupted lease leaves listeners running until exact rule removal
	// succeeds. In particular, do not release the lifecycle lock on failure.
	serving, closeListeners := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	announced := false
	defer func() {
		if announced {
			_, _ = fmt.Fprintln(stdout, supervisedStopping)
		}
		for cleanup() != nil {
			time.Sleep(time.Second)
		}
		closeListeners()
		workers.Wait()
		for finish() != nil {
			time.Sleep(time.Second)
		}
	}()
	results := make(chan error, len(listeners))
	for _, args := range listeners {
		ready := make(listenerReady)
		workers.Go(func() { results <- serve(serving, args, ready) })
		select {
		case <-ready:
		case err := <-results:
			return errors.Join(errors.New("ROOT Socket listener stopped before readiness"), err)
		case <-stopping.Done():
			return nil
		}
	}
	if stopping.Err() != nil {
		return nil
	}
	if err := install(); err != nil {
		return fmt.Errorf("ROOT Socket rules failed: %w", err)
	}
	if stopping.Err() != nil {
		return nil
	}
	if _, err := fmt.Fprintln(stdout, supervisedReady); err != nil {
		return err
	}
	announced = true
	select {
	case <-stopping.Done():
		return nil
	case err := <-results:
		return errors.Join(errors.New("ROOT Socket listener exited"), err)
	}
}
