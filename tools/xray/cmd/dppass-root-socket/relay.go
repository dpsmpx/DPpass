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
	planner *tcpPlanner,
	journal *evidenceJournal,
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
			var observation *observedFlow
			if journal != nil {
				observation = journal.begin()
			}
			workers.Go(func() {
				defer func() { <-slots }()
				forward(ctx, client, resolve, dial, planner, observation)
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
	planner *tcpPlanner,
	observation *observedFlow,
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
	finishHalf := func(to *net.TCPConn, err error) bool {
		if err != nil || to.CloseWrite() != nil {
			closeBoth()
			return false
		}
		return true
	}
	finished := make(chan bool, 1)
	go func() {
		var err error
		if planner != nil {
			err = planner.copy(ctx, upstream, client, observation)
		} else {
			_, err = io.Copy(upstream, client)
		}
		finished <- finishHalf(upstream, err)
	}()
	var source io.Reader = upstream
	var destination io.Writer = client
	if observation != nil {
		source = observedReply{upstream, observation}
		destination = &observedDelivery{Writer: client, ctx: ctx, flow: observation}
	}
	received, err := io.Copy(destination, source)
	if err != nil && observation != nil {
		observation.finishTimeout(ctx)
	}
	replied := finishHalf(client, err)
	sent := <-finished
	if sent && replied && observation != nil {
		observation.finish(ctx, received)
	}
}
