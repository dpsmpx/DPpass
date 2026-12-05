//go:build linux

package workerproc

import (
	"context"
	"net"
	"os"
	"os/exec"
	"sync/atomic"
)

// ProtectionFD is inherited only by the explicitly protected launch path.
// The trusted worker must initialize its protector from this fd before it
// opens network sockets, and close every socket for which Protect fails.
const ProtectionFD = 3

// StartProtected couples configuration acceptance and an authenticated
// protection channel. It does not sandbox arbitrary executables or
// independently prove that a worker uses the channel for every socket.
func (s *Supervisor) StartProtected(ctx context.Context, config []byte, protect func(int) bool) error {
	if len(config) == 0 || len(config) > maxConfigBytes {
		return ErrConfig
	}
	if protect == nil {
		return ErrProtection
	}
	return s.start(ctx, config, func() (attachment, error) {
		conn, file, err := ProtectionPair()
		if err != nil {
			return nil, err
		}
		return &protectionAttachment{conn: conn, file: file, protect: protect, done: make(chan struct{})}, nil
	})
}

type protectionAttachment struct {
	conn *net.UnixConn
	file *os.File
	protect func(int) bool
	done chan struct{}
	closed atomic.Bool
	failed atomic.Bool
}

func (a *protectionAttachment) attach(cmd *exec.Cmd) {
	cmd.ExtraFiles = []*os.File{a.file}
}

func (a *protectionAttachment) started(process *os.Process) {
	_ = a.file.Close()
	uid := uint32(os.Getuid())
	go func() {
		defer close(a.done)
		defer a.conn.Close()
		for !a.closed.Load() {
			if err := protectOne(a.conn, process.Pid, uid, a.protect, false); err != nil {
				if !a.closed.Load() {
					a.failed.Store(true)
					// Kill only the exact handle owned by this launch.
					_ = process.Kill()
				}
				return
			}
		}
	}()
}

func (a *protectionAttachment) healthy() bool {
	return !a.closed.Load() && !a.failed.Load()
}

func (a *protectionAttachment) close() {
	a.closed.Store(true)
	_ = a.file.Close()
	_ = a.conn.Close()
}

// Called only after started. Do not release the session while a platform
// protection callback may still be using its borrowed descriptor.
func (a *protectionAttachment) wait() {
	<-a.done
}
