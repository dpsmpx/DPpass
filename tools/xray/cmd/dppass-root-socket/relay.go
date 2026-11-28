//go:build linux

package main

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
)

// serve owns the listener and all accepted sockets. An accept error or
// cancellation stops new work and joins the existing flows before returning.
func serve(
	ctx context.Context,
	listener *net.TCPListener,
	limit int,
	resolve func(*net.TCPConn) (netip.AddrPort, error),
	dial func(context.Context, netip.AddrPort) (*net.TCPConn, error),
) error {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	var workers sync.WaitGroup
	defer func() {
		cancel()
		_ = listener.Close()
		stop()
		workers.Wait()
	}()

	slots := make(chan struct{}, limit)
	for {
		client, err := listener.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			workers.Go(func() {
				defer func() { <-slots }()
				forward(ctx, client, resolve, dial)
			})
		default:
			_ = client.Close()
		}
	}
}

func forward(
	ctx context.Context,
	client *net.TCPConn,
	resolve func(*net.TCPConn) (netip.AddrPort, error),
	dial func(context.Context, netip.AddrPort) (*net.TCPConn, error),
) {
	defer client.Close()
	address, err := resolve(client)
	if err != nil || !allowedDestination(address) || ctx.Err() != nil {
		return
	}
	upstream, err := dial(ctx, address)
	if err != nil {
		return
	}
	defer upstream.Close()
	closeBoth := func() {
		_ = client.Close()
		_ = upstream.Close()
	}
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	copyHalf := func(to, from *net.TCPConn) {
		if _, err := io.Copy(to, from); err != nil {
			closeBoth()
			return
		}
		if err := to.CloseWrite(); err != nil {
			closeBoth()
		}
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		copyHalf(upstream, client)
	}()
	copyHalf(client, upstream)
	<-finished
}
