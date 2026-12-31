//go:build linux

package workerproc

import (
	"context"
	"net"
	"os"
	"os/exec"
	"sync/atomic"
	"syscall"
)

// DataFD is inherited only by StartProtectedData, alongside ProtectionFD.
const DataFD = 4

func dataUnixConn(file *os.File) (*net.UnixConn, error) {
	if file == nil {
		return nil, ErrProtocol
	}
	raw, err := file.SyscallConn()
	if err != nil {
		return nil, ErrProtocol
	}
	valid := false
	if err := raw.Control(func(fd uintptr) {
		domain, e := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_DOMAIN)
		kind, k := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_TYPE)
		_, p := syscall.Getpeername(int(fd))
		valid = e == nil && k == nil && p == nil && domain == syscall.AF_UNIX && kind == syscall.SOCK_STREAM
	}); err != nil || !valid {
		return nil, ErrProtocol
	}
	conn, err := net.FileConn(file)
	if err != nil {
		return nil, ErrProtocol
	}
	unix, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		return nil, ErrProtocol
	}
	return unix, nil
}

// OpenWorkerData duplicates the trusted inherited stream; caller closes file.
func OpenWorkerData(file *os.File) (*DataChannel, error) {
	conn, err := dataUnixConn(file)
	if err != nil {
		return nil, err
	}
	return NewDataChannel(conn, WorkerSide)
}

func dataPair() (*DataChannel, *os.File, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, ErrProtocol
	}
	parent := os.NewFile(uintptr(fds[0]), "worker-data-parent")
	child := os.NewFile(uintptr(fds[1]), "worker-data-child")
	conn, err := dataUnixConn(parent)
	_ = parent.Close()
	if err != nil {
		_ = child.Close()
		return nil, nil, err
	}
	channel, err := NewDataChannel(conn, ParentSide)
	if err != nil {
		_ = conn.Close()
		_ = child.Close()
		return nil, nil, err
	}
	return channel, child, nil
}

// StartProtectedData starts an explicitly data-capable trusted worker.
// The child must use both inherited descriptors; no fallback is permitted.
func (s *Supervisor) StartProtectedData(ctx context.Context, config []byte, protect func(int) bool) (*DataChannel, error) {
	if len(config) == 0 || len(config) > maxConfigBytes {
		return nil, ErrConfig
	}
	if protect == nil {
		return nil, ErrProtection
	}
	var a *dataAttachment
	err := s.start(ctx, config, func() (attachment, error) {
		conn, file, err := ProtectionPair()
		if err != nil {
			return nil, err
		}
		p := &protectionAttachment{conn: conn, file: file, protect: protect, done: make(chan struct{})}
		data, child, err := dataPair()
		if err != nil {
			p.close()
			return nil, err
		}
		a = &dataAttachment{protection: p, data: data, file: child, done: make(chan struct{})}
		return a, nil
	})
	if err != nil {
		return nil, err
	}
	return a.data, nil
}

type dataAttachment struct {
	protection *protectionAttachment
	data *DataChannel
	file *os.File
	done chan struct{}
	closed atomic.Bool
}

func (a *dataAttachment) attach(cmd *exec.Cmd) {
	a.protection.attach(cmd)
	cmd.ExtraFiles = append(cmd.ExtraFiles, a.file)
}

func (a *dataAttachment) started(process *os.Process) {
	_ = a.file.Close()
	a.protection.started(process)
	go func() {
		defer close(a.done)
		<-a.data.Done()
		if !a.closed.Load() {
			_ = process.Kill()
		}
	}()
}

func (a *dataAttachment) healthy() bool {
	if a.closed.Load() || !a.protection.healthy() {
		return false
	}
	select {
	case <-a.data.Done():
		return false
	default:
		return true
	}
}

func (a *dataAttachment) close() {
	a.closed.Store(true)
	_ = a.file.Close()
	a.protection.close()
	_ = a.data.Close()
}

func (a *dataAttachment) wait() {
	a.protection.wait()
	<-a.done
}
