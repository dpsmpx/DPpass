//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/sys/unix"
)

func serve(ctx context.Context, queue uint16, stdout io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_NETFILTER)
	if err != nil {
		return fmt.Errorf("open NFQUEUE socket: %w", err)
	}
	// Only this unicast socket owns the queue. Close releases that binding,
	// including when configuration fails, without global family unbinding.
	defer unix.Close(fd)
	kernel := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := unix.Bind(fd, kernel); err != nil {
		return fmt.Errorf("bind netlink socket: %w", err)
	}
	send := func(sendCtx context.Context, raw []byte) error {
		for {
			if err := sendCtx.Err(); err != nil {
				return err
			}
			err := unix.Sendto(fd, raw, 0, kernel)
			if err != unix.EINTR {
				return err
			}
		}
	}
	var acceptBuffer [32]byte
	accept := func(id uint32) error {
		if err := send(ctx, verdict(acceptBuffer[:0], queue, id)); err != nil {
			return fmt.Errorf("send NF_ACCEPT: %w", err)
		}
		return nil
	}
	buffer := make([]byte, 64*1024)
	initial, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for i, bind := range []bool{true, false} {
		sequence := uint32(i + 1)
		if err := send(initial, config(queue, sequence, bind)); err != nil {
			return fmt.Errorf("configure NFQUEUE: %w", err)
		}
		if err := receive(initial, fd, buffer, queue, sequence, accept); err != nil {
			return fmt.Errorf("configure NFQUEUE: %w", err)
		}
	}
	cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ready(stdout); err != nil {
		return err
	}
	return receive(ctx, fd, buffer, queue, 0, accept)
}

func receive(ctx context.Context, fd int, buffer []byte, queue uint16, pending uint32, accept func(uint32) error) error {
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, err := unix.Poll(poll, 100)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("poll NFQUEUE: %w", err)
		}
		if poll[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return errors.New("NFQUEUE socket lost data or closed")
		}
		if poll[0].Revents&unix.POLLIN == 0 {
			continue
		}
		n, _, flags, from, err := unix.Recvmsg(fd, buffer, nil, 0)
		if err == unix.EINTR || err == unix.EAGAIN {
			continue
		}
		if err != nil {
			return fmt.Errorf("read NFQUEUE: %w", err)
		}
		peer, ok := from.(*unix.SockaddrNetlink)
		if !ok || peer.Pid != 0 || peer.Groups != 0 {
			continue
		}
		if flags&unix.MSG_TRUNC != 0 || n == 0 {
			return errors.New("truncated or empty NFQUEUE datagram")
		}
		ack, err := process(buffer[:n], queue, pending, accept)
		if err != nil || ack {
			return err
		}
	}
}
