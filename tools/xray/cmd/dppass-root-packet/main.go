//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/dpsmpx/dppass/tools/xray/localdpi"
)

const protocolVersion = "dppass-root-packet/1"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Geteuid(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, uid int, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 1 && args[0] == "--version" {
		_, err := fmt.Fprintln(stdout, protocolVersion)
		return err
	}
	if len(args) > 0 && args[0] == "plan-wsize" {
		return planWindow(args[1:], stdin, stdout)
	}
	if len(args) != 2 || args[0] != "serve" {
		return errors.New("usage: dppass-root-packet serve <queue-number>")
	}
	queue, err := strconv.ParseUint(args[1], 10, 16)
	if err != nil || queue == 0 || strconv.FormatUint(queue, 10) != args[1] {
		return errors.New("NFQUEUE number must be a canonical decimal in 1..65535")
	}
	if uid != 0 {
		return errors.New("ROOT packet helper requires effective UID 0")
	}
	err = serve(ctx, uint16(queue), stdout)
	if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
		return nil
	}
	return err
}

// Register only the baseline the bound queue can execute. Packet metadata
// does not identify TLS/HTTP/QUIC content and never becomes model evidence.
func ready(stdout io.Writer) error {
	caps, err := localdpi.NewCapabilities(localdpi.RootPacket, true, []localdpi.Support{
		{Transport: localdpi.TLS, MethodID: "pass"},
		{Transport: localdpi.HTTP, MethodID: "pass"},
		{Transport: localdpi.QUIC, MethodID: "pass"},
	})
	if err != nil {
		return err
	}
	var receipt strings.Builder
	fmt.Fprintf(&receipt, "ready %d", caps.Kind())
	for _, transport := range []localdpi.Transport{localdpi.TLS, localdpi.HTTP, localdpi.QUIC} {
		fmt.Fprintf(&receipt, " %d=%s", transport, strings.Join(caps.Candidates(transport), ","))
	}
	_, err = fmt.Fprintln(stdout, receipt.String())
	return err
}
