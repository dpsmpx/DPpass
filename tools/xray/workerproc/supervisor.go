// Package workerproc owns one independent backend process (D-138).
// It does not configure routes, open network sockets or grant VPN protection.
package workerproc

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

const (
	Hello = "DPWORKER/2\n"
	startLimit = 5 * time.Second
	stopLimit = 2 * time.Second
)

var (
	ErrBusy = errors.New("worker: previous process has not exited")
	ErrStart = errors.New("worker: launch failed")
	ErrHandshake = errors.New("worker: readiness handshake failed")
	ErrStop = errors.New("worker: shutdown not confirmed")
	ErrConfig = errors.New("worker: configuration not accepted")
)

// Supervisor owns an exact process handle, never a PID looked up by name.
// The executable and fixed arguments must come from the trusted app,
// not from an imported subscription. Identity/digest checks are a separate
// prerequisite of the platform launcher. No config/secrets belong in argv.
type Supervisor struct {
	mu sync.Mutex
	executable string
	args []string
	current *child
	prepareExecutable func(context.Context, *exec.Cmd) (io.Closer, error)
}

// Attachment belongs to exactly one child; it is prepared before exec,
// started with the actual process handle, and retired before the slot is freed.
type attachment interface {
	attach(*exec.Cmd)
	started(*os.Process)
	healthy() bool
	close()
	wait()
}

type child struct {
	cmd *exec.Cmd
	input *os.File
	output *os.File
	done chan struct{}
	closeOnce sync.Once
	ready bool // guarded by Supervisor.mu
	attachment attachment
}

func (c *child) closeInput() {
	c.closeOnce.Do(func() {
		_ = c.input.Close()
		_ = c.output.Close()
		if c.attachment != nil {
			c.attachment.close()
		}
	})
}

func (c *child) healthy() bool {
	return !c.exited() && (c.attachment == nil || c.attachment.healthy())
}

func (c *child) exited() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

func New(executable string, args []string) (*Supervisor, error) {
	if !filepath.IsAbs(executable) {
		return nil, ErrStart
	}
	return &Supervisor{executable: executable, args: append([]string(nil), args...)}, nil
}

// Start waits for a fixed-size versioned hello on a private inherited pipe.
// No public listener, shell, inherited environment or worker logs.
// The hello is a startup acknowledgement, not evidence of socket protection.
// Start is a lifecycle-only operation; no network configuration is accepted.
func (s *Supervisor) Start(ctx context.Context) error {
	return s.start(ctx, nil, nil)
}

// StartConfigured sends a bounded configuration after the hello. No config
// is put in argv, the environment or a file. An explicit ack is mandatory.
// The caller retains ownership of config and must not mutate it during this call.
func (s *Supervisor) StartConfigured(ctx context.Context, config []byte) error {
	if len(config) == 0 || len(config) > maxConfigBytes {
		return ErrConfig
	}
	return s.start(ctx, config, nil)
}

func (s *Supervisor) start(ctx context.Context, config []byte, prepare func() (attachment, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current != nil && !s.current.exited() {
		return ErrBusy
	}
	if ctx.Err() != nil {
		return ErrStart
	}
	ctx, cancel := context.WithTimeout(ctx, startLimit)
	defer cancel()

	inRead, inWrite, err := os.Pipe()
	if err != nil {
		return ErrStart
	}
	defer inRead.Close()
	outRead, outWrite, err := os.Pipe()
	if err != nil {
		_ = inWrite.Close()
		return ErrStart
	}
	defer outWrite.Close()

	cmd := exec.Command(s.executable, s.args...)
	cmd.Env = []string{}
	cmd.Stdin = inRead
	cmd.Stdout = outWrite
	// A nil Stderr discards output, including potentially sensitive errors.
	var extra attachment
	if prepare != nil {
		var err error
		extra, err = prepare()
		if err != nil {
			_ = inWrite.Close()
			_ = outRead.Close()
			return ErrStart
		}
		extra.attach(cmd)
	}
	if s.prepareExecutable != nil {
		file, err := s.prepareExecutable(ctx, cmd)
		if err != nil {
			if extra != nil { extra.close() }
			_ = inWrite.Close()
			_ = outRead.Close()
			return ErrStart
		}
		defer file.Close()
	}
	if err := cmd.Start(); err != nil {
		if extra != nil {
			extra.close()
		}
		_ = inWrite.Close()
		_ = outRead.Close()
		return ErrStart
	}
	_ = inRead.Close()
	_ = outWrite.Close()

	c := &child{cmd: cmd, input: inWrite, output: outRead, done: make(chan struct{}), attachment: extra}
	s.current = c
	if extra != nil {
		extra.started(cmd.Process)
	}
	go func() {
		_ = cmd.Wait()
		c.closeInput()
		if extra != nil {
			extra.wait()
		}
		close(c.done)
	}()
	ready := make(chan bool, 1)
	go func() {
		var buf [len(Hello)]byte
		_, err := io.ReadFull(outRead, buf[:])
		ready <- err == nil && string(buf[:]) == Hello
	}()
	select {
	case ok := <-ready:
		if ok && ctx.Err() == nil && c.healthy() {
			if config == nil {
				c.ready = true
				return nil
			}
			// A single request in flight. If the child does not consume
			// the config or reply, close both pipes before killing it.
			payload := append([]byte(nil), config...)
			reply := make(chan bool, 1)
			go func() {
				defer clear(payload)
				if err := writeMessage(c.input, configure, payload); err != nil {
					reply <- false
					return
				}
				kind, data, err := readMessage(c.output)
				clear(data)
				reply <- err == nil && kind == accepted
			}()
			select {
			case ok := <-reply:
				if ok && ctx.Err() == nil && c.healthy() {
					c.ready = true
					return nil
				}
			case <-c.done:
			case <-ctx.Done():
			}
			c.closeInput()
			_ = c.cmd.Process.Kill()
			return ErrConfig
		}
	case <-c.done:
	case <-ctx.Done():
	}
	// The slot stays owned until Wait confirms exit, even if Kill fails.
	c.closeInput()
	_ = c.cmd.Process.Kill()
	return ErrHandshake
}

func (s *Supervisor) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current != nil && s.current.ready && s.current.healthy()
}

// Snapshot requests one bounded read-only reply from an explicitly
// snapshot-capable worker. Failure retires the exact generation; no retry
// on a potentially desynchronized control pipe.
func (s *Supervisor) Snapshot(ctx context.Context)([]byte,error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c:=s.current
	if c==nil || !c.ready || !c.healthy() || ctx.Err()!=nil{return nil,ErrProtocol}
	ctx,cancel:=context.WithTimeout(ctx,time.Second)
	defer cancel()
	type reply struct{data []byte;err error}
	result:=make(chan reply,1)
	go func(){
		if err:=writeMessage(c.input,snapshotRequest,nil);err!=nil{result<-reply{err:err};return}
		kind,data,err:=readMessage(c.output)
		if err!=nil || kind!=snapshotResponse{result<-reply{err:ErrProtocol};return}
		result<-reply{data:data}
	}()
	select {
	case r:=<-result:
		if r.err==nil && ctx.Err()==nil && c.healthy(){return r.data,nil}
	case <-c.done:
	case <-ctx.Done():
	}
	c.ready=false
	c.closeInput()
	_ = c.cmd.Process.Kill()
	return nil,ErrProtocol
}

// Stop asks the exact worker to exit via EOF on stdin. A deadline triggers
// forced termination, but does not release the slot before Wait returns.
// The caller must not retire platform protection on ErrStop.
func (s *Supervisor) Stop(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.current
	if c == nil || c.exited() {
		s.current = nil
		return nil
	}
	c.ready = false
	c.closeInput()
	ctx, cancel := context.WithTimeout(ctx, stopLimit)
	defer cancel()
	select {
	case <-c.done:
		s.current = nil
		return nil
	case <-ctx.Done():
		_ = c.cmd.Process.Kill()
		if c.exited() {
			s.current = nil
			return nil
		}
		return ErrStop
	}
}
