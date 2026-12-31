//go:build linux

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"time"

	core "github.com/v2fly/v2ray-core/v5"
	"github.com/v2fly/v2ray-core/v5/common"
	"github.com/v2fly/v2ray-core/v5/common/buf"
	vnet "github.com/v2fly/v2ray-core/v5/common/net"
	"github.com/v2fly/v2ray-core/v5/dppass-workerproc"
	"github.com/v2fly/v2ray-core/v5/features/policy"
	"github.com/v2fly/v2ray-core/v5/features/routing"
	"github.com/v2fly/v2ray-core/v5/transport"
)

// VMess AEAD's packet encoder in the pinned core silently drops empty
// buffers and packets exceeding its authentication chunk capacity.
// Keep a conservative explicit subset, never split a UDP datagram.
const candidateUDPMax = workerproc.V2FlyMaxUDPData
const candidateHalfCloseLimit = 5 * time.Second

func runData(protector *workerproc.ProtectionClient) error {
	file := os.NewFile(workerproc.DataFD, "worker-data")
	if file == nil {
		return errConfig
	}
	data, err := workerproc.OpenWorkerData(file)
	_ = file.Close()
	if err != nil {
		return err
	}
	return workerproc.ServeConfiguredData(os.Stdin, os.Stdout, data,
		func(config []byte) (io.Closer, workerproc.WorkerHandler, error) {
			instance, err := startCore(config, protector.Protect)
			if err != nil {
				return nil, nil, err
			}
			handler, err := candidateHandler(instance)
			return instance, handler, err
		})
}

func candidateHandler(instance *core.Instance) (workerproc.WorkerHandler, error) {
	dispatcher, ok := instance.GetFeature(routing.DispatcherType()).(routing.Dispatcher)
	if !ok {
		return nil, errConfig
	}
	// Deliberately use the pinned Link API: the public net.Conn wrapper
	// neither exposes a half-close nor implements real deadlines.
	return func(flow *workerproc.WorkerFlow) {
		target := flow.Endpoint()
		ip := vnet.IPAddress(target.Addr().AsSlice())
		port := vnet.Port(target.Port())
		dest := vnet.TCPDestination(ip, port)
		if flow.Kind() == workerproc.OpenUDP {
			dest = vnet.UDPDestination(ip, port)
		}
		ctx := policy.ContextWithBufferPolicy(flow.Context(), policy.Buffer{PerConnection: 64 * 1024})
		link, err := dispatcher.Dispatch(ctx, dest)
		if err != nil {
			return
		}
		relayLink(flow, link)
	}, nil
}

func relayLink(flow *workerproc.WorkerFlow, link *transport.Link) {
	if link == nil || link.Reader == nil || link.Writer == nil {
		return
	}
	interrupt := func() {
		_ = common.Interrupt(link.Reader)
		_ = common.Interrupt(link.Writer)
	}
	stop := context.AfterFunc(flow.Context(), interrupt)
	defer func() { stop(); interrupt() }()
	if flow.Accept() != nil {
		return
	}
	done := make(chan bool, 2)
	go func() { done <- relayUplink(flow, link.Writer) }()
	go func() { done <- relayDownlink(flow, link.Reader) }()
	// A successful TCP FIN permits the reverse direction to drain.
	// Every error or UDP termination cancels both directions.
	if <-done && flow.Kind() == workerproc.OpenTCP {
		timer := time.NewTimer(candidateHalfCloseLimit)
		defer timer.Stop()
		select {
		case <-done:
			return
		case <-flow.Context().Done():
		case <-timer.C:
		}
	}
	flow.Abort()
	interrupt()
	<-done
}

func relayUplink(flow *workerproc.WorkerFlow, writer buf.Writer) bool {
	for {
		frame, err := flow.Receive()
		if err != nil {
			return false
		}
		switch frame.Kind {
		case workerproc.FinishTCP:
			return common.Close(writer) == nil
		case workerproc.TCPData:
			mb := buf.MergeBytes(nil, frame.Data)
			clear(frame.Data)
			if writer.WriteMultiBuffer(mb) != nil {
				return false
			}
		case workerproc.UDPData:
			if len(frame.Data) == 0 || len(frame.Data) > candidateUDPMax {
				clear(frame.Data)
				return false
			}
			b := buf.NewWithSize(int32(len(frame.Data)))
			copy(b.Extend(int32(len(frame.Data))), frame.Data)
			clear(frame.Data)
			if writer.WriteMultiBuffer(buf.MultiBuffer{b}) != nil {
				return false
			}
		default:
			clear(frame.Data)
			return false
		}
	}
}

func sendBuffers(flow *workerproc.WorkerFlow, mb buf.MultiBuffer) bool {
	defer buf.ReleaseMulti(mb)
	for _, b := range mb {
		if b == nil {
			continue
		}
		data := b.Bytes()
		if flow.Kind() == workerproc.OpenUDP {
			// Network datagrams outside the supported range are packet
			// loss, not an IPC failure. Preserve the association and any
			// valid datagrams in the same read (including after MTU probes).
			if len(data) == 0 || len(data) > candidateUDPMax {
				continue
			}
			if flow.Send(workerproc.UDPData, data) != nil {
				return false
			}
			continue
		}
		for len(data) > 0 {
			n := min(len(data), workerproc.MaxTCPData)
			if flow.Send(workerproc.TCPData, data[:n]) != nil {
				return false
			}
			data = data[n:]
		}
	}
	return true
}

func relayDownlink(flow *workerproc.WorkerFlow, reader buf.Reader) bool {
	for {
		mb, err := reader.ReadMultiBuffer()
		if !sendBuffers(flow, mb) {
			return false
		}
		if err != nil {
			return flow.Kind() == workerproc.OpenTCP && errors.Is(err, io.EOF) &&
				flow.Send(workerproc.FinishTCP, nil) == nil
		}
	}
}
