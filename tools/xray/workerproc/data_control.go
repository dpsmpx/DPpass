package workerproc

import (
	"context"
	"io"
)

// ServeConfiguredData is for the trusted worker process entry point. It
// owns the control input and worker-side data generation. Core closure
// follows dispatcher shutdown; no network configuration is accepted twice.
func ServeConfiguredData(in io.ReadCloser, out io.Writer, channel *DataChannel,
	start func([]byte) (io.Closer, WorkerHandler, error)) error {
	if in == nil || channel == nil || channel.side != WorkerSide || start == nil {
		return ErrConfig
	}
	defer in.Close()
	defer channel.Close()
	var handler WorkerHandler
	return serveConfigured(in, out, func(data []byte) (io.Closer, error) {
		instance, h, err := start(data)
		if err == nil && h == nil {
			err = ErrConfig
		}
		handler = h
		return instance, err
	}, func() error {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		dataDone := make(chan error, 1)
		controlDone := make(chan error, 1)
		go func() { dataDone <- ServeWorkerData(ctx, channel, handler) }()
		go func() { controlDone <- expectControlEOF(in) }()
		select {
		case err := <-controlDone:
			cancel()
			_ = channel.Close()
			<-dataDone
			return err
		case err := <-dataDone:
			// Closing the inherited pipe releases its reader where the
			// platform supports it. In all cases the worker entry point exits.
			_ = in.Close()
			return err
		}
	})
}
