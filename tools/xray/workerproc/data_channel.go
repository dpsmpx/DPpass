package workerproc

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

var ErrDataBusy = errors.New("worker: data direction busy")
var ErrDataClosed = errors.New("worker: data channel closed")

const dataWriteLimit = 10 * time.Second

// DataChannel owns one connected private stream and one flow generation.
// The caller authenticates and supplies the stream; this type never listens
// or dials. One reader and one writer can run concurrently; additional
// operations in the same direction are refused without buffering payloads.
// The caller owns outbound data until Send returns. Receive transfers ownership.
// A failed in-flight operation retires the whole generation.
type DataChannel struct {
	conn        net.Conn
	side        FlowSide
	table       FlowTable
	read, write chan struct{}
	done        chan struct{}
	once        sync.Once
}

func NewDataChannel(conn net.Conn, side FlowSide) (*DataChannel, error) {
	if conn == nil || (side != ParentSide && side != WorkerSide) {
		return nil, ErrProtocol
	}
	return &DataChannel{conn: conn, side: side, read: make(chan struct{}, 1), write: make(chan struct{}, 1), done: make(chan struct{})}, nil
}

func (c *DataChannel) Done() <-chan struct{} { return c.done }

func (c *DataChannel) Close() error {
	c.once.Do(func() { close(c.done); c.table.Abort(); _ = c.conn.Close() })
	return nil
}

func (c *DataChannel) enter(ctx context.Context, gate chan struct{}) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-c.done:
		return ErrDataClosed
	default:
	}
	select {
	case gate <- struct{}{}:
	default:
		return ErrDataBusy
	}
	if err := ctx.Err(); err != nil {
		<-gate
		return err
	}
	select {
	case <-c.done:
		<-gate
		return ErrDataClosed
	default:
		return nil
	}
}

// finish makes cancellation during I/O fatal, since a partial frame cannot
// be recovered. The callback closes the stream to unblock both directions.
func (c *DataChannel) finish(ctx context.Context, stop func() bool, err error) error {
	if !stop() || ctx.Err() != nil {
		_ = c.Close()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrDataClosed
	}
	if err != nil {
		_ = c.Close()
		return err
	}
	select {
	case <-c.done:
		return ErrDataClosed
	default:
		return nil
	}
}

func (c *DataChannel) Send(ctx context.Context, f Frame) error {
	ctx, cancel := context.WithTimeout(ctx, dataWriteLimit)
	defer cancel()
	if err := c.enter(ctx, c.write); err != nil {
		return err
	}
	defer func() { <-c.write }()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	// Commit the local transition before bytes can be seen by the peer.
	err := c.table.Apply(c.side, f)
	if err == nil {
		err = WriteFrame(c.conn, f)
	}
	return c.finish(ctx, stop, err)
}

func (c *DataChannel) Receive(ctx context.Context) (Frame, error) {
	if err := c.enter(ctx, c.read); err != nil {
		return Frame{}, err
	}
	defer func() { <-c.read }()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	other := ParentSide
	if c.side == ParentSide {
		other = WorkerSide
	}
	f, err := ReadFrame(c.conn)
	if err == nil {
		err = c.table.Apply(other, f)
	}
	if err = c.finish(ctx, stop, err); err != nil {
		clear(f.Data)
		return Frame{}, err
	}
	// The dispatcher must still discard data for locally cancelled flows at
	// delivery time: a local CLOSE can race with the return from Receive.
	return f, nil
}
