//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"
)

const protocolVersion = "dppass-root-socket/1"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Geteuid(), os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, uid int, stdout io.Writer) error {
	if len(args) == 1 && args[0] == "--version" {
		_, err := fmt.Fprintln(stdout, protocolVersion)
		return err
	}
	if len(args) > 0 && args[0] == "supervise" {
		return runSupervisor(ctx, args[1:], uid, os.Stdin, stdout)
	}
	if (len(args) != 2 && len(args) != 3 && len(args) != 6) ||
		args[0] != "serve" || (len(args) > 2 && args[2] != "tcp-plan") {
		return errors.New("usage: dppass-root-socket serve <loopback:port> [tcp-plan [epoch-file session-id snapshot-file]]")
	}
	network, address, err := listenerAddress(args[1])
	if err != nil {
		return err
	}
	if uid != 0 {
		return errors.New("ROOT socket helper requires effective UID 0")
	}
	var planner *tcpPlanner
	if len(args) > 2 {
		planner, err = newTCPPlanner(true)
		if err != nil {
			return err
		}
	}
	var journal *evidenceJournal
	if len(args) == 6 {
		journal, err = newEvidenceJournal(args[3], args[4], args[5], planner.capabilities)
		if err != nil {
			return err
		}
	}
	config := net.ListenConfig{}
	listener, err := config.Listen(ctx, network, address.String())
	if err != nil {
		return err
	}
	defer listener.Close()
	if _, err := fmt.Fprintln(stdout, "ready"); err != nil {
		return err
	}
	if journal != nil {
		flushCtx, cancel := context.WithCancel(ctx)
		flushed := make(chan struct{})
		go func() {
			defer close(flushed)
			journal.flush(flushCtx)
		}()
		defer func() { cancel(); <-flushed }()
	}
	return serve(ctx, listener.(*net.TCPListener), 64, originalDestination, dialDestination, planner, journal)
}

func listenerAddress(raw string) (string, netip.AddrPort, error) {
	address, err := netip.ParseAddrPort(raw)
	if err == nil && address.Port() != 0 {
		switch address.Addr() {
		case netip.AddrFrom4([4]byte{127, 0, 0, 1}):
			return "tcp4", address, nil
		case netip.IPv6Loopback():
			return "tcp6", address, nil
		}
	}
	return "", netip.AddrPort{}, errors.New("listener must use 127.0.0.1 or ::1 and a nonzero port")
}

func dialDestination(ctx context.Context, address netip.AddrPort) (*net.TCPConn, error) {
	network := "tcp4"
	if address.Addr().Is6() {
		network = "tcp6"
	}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, network, address.String())
	if err != nil {
		return nil, err
	}
	return conn.(*net.TCPConn), nil
}
