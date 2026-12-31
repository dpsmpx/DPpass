//go:build linux

package workerproc

import (
	"errors"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

var ErrProtection = errors.New("worker: socket protection denied")

const protectionTimeout = 2 * time.Second

// ProtectionPair creates a private inherited Unix packet channel. The
// receiving end requests per-message kernel credentials: SO_PEERCRED on
// a socketpair would identify its creator, not the process inheriting it.
func ProtectionPair() (*net.UnixConn, *os.File, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, ErrProtection
	}
	if err = syscall.SetsockoptInt(fds[0], syscall.SOL_SOCKET, syscall.SO_PASSCRED, 1); err != nil {
		_ = syscall.Close(fds[0])
		_ = syscall.Close(fds[1])
		return nil, nil, ErrProtection
	}
	parent := os.NewFile(uintptr(fds[0]), "worker-protection-parent")
	child := os.NewFile(uintptr(fds[1]), "worker-protection-child")
	conn, err := protectionConn(parent)
	_ = parent.Close()
	if err != nil {
		_ = child.Close()
		return nil, nil, err
	}
	return conn, child, nil
}

func protectionConn(file *os.File) (*net.UnixConn, error) {
	conn, err := net.FileConn(file)
	if err != nil {
		return nil, ErrProtection
	}
	unix, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		return nil, ErrProtection
	}
	return unix, nil
}

// Linux caps SCM_RIGHTS at 253 descriptors. Read enough ancillary data
// to close every descriptor even when the message is rejected.
func ancillaryBuffer() []byte {
	return make([]byte, syscall.CmsgSpace(253*4)+syscall.CmsgSpace(syscall.SizeofUcred))
}

func parseAncillary(data []byte) (fds []int, cred *syscall.Ucred, valid bool) {
	messages, err := syscall.ParseSocketControlMessage(data)
	if err != nil {
		return nil, nil, false
	}
	valid = true
	for _, msg := range messages {
		switch {
		case msg.Header.Level == syscall.SOL_SOCKET && msg.Header.Type == syscall.SCM_RIGHTS:
			rights, err := syscall.ParseUnixRights(&msg)
			fds = append(fds, rights...)
			valid = valid && err == nil
		case msg.Header.Level == syscall.SOL_SOCKET && msg.Header.Type == syscall.SCM_CREDENTIALS:
			c, err := syscall.ParseUnixCredentials(&msg)
			if err != nil || cred != nil {
				valid = false
			} else {
				cred = c
			}
		default:
			valid = false
		}
	}
	return
}

func closeRights(fds []int) {
	for _, fd := range fds {
		_ = syscall.Close(fd)
	}
}

func freshIPSocket(fd int) bool {
	domain, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_DOMAIN)
	if err != nil || (domain != syscall.AF_INET && domain != syscall.AF_INET6) {
		return false
	}
	kind, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
	if err != nil || (kind != syscall.SOCK_STREAM && kind != syscall.SOCK_DGRAM) {
		return false
	}
	if _, err := syscall.Getpeername(fd); err != syscall.ENOTCONN {
		return false
	}
	addr, err := syscall.Getsockname(fd)
	if err != nil {
		return false
	}
	switch a := addr.(type) {
	case *syscall.SockaddrInet4:
		return a.Port == 0 && a.Addr == [4]byte{}
	case *syscall.SockaddrInet6:
		return a.Port == 0 && a.Addr == [16]byte{}
	default:
		return false
	}
}

// ProtectOne handles one packet. The callback borrows the received fd;
// it must return promptly and must neither retain nor close it. A true
// response is sent only after credentials, socket state and callback pass.
// A false return from the callback is terminal for this request. The
// trusted worker must close its original socket on any request failure.
func ProtectOne(conn *net.UnixConn, pid int, uid uint32, protect func(int) bool) error {
	return protectOne(conn, pid, uid, protect, true)
}

// A session broker may be idle indefinitely. Closing the channel unblocks
// its read; replies remain bounded. The callback is a trusted platform call.
func protectOne(conn *net.UnixConn, pid int, uid uint32, protect func(int) bool, boundedRead bool) error {
	if conn == nil || pid <= 0 || protect == nil {
		return ErrProtection
	}
	var readDeadline time.Time
	if boundedRead {
		readDeadline = time.Now().Add(protectionTimeout)
	}
	if err := conn.SetReadDeadline(readDeadline); err != nil {
		return ErrProtection
	}
	defer conn.SetDeadline(time.Time{})
	var body [1]byte
	oob := ancillaryBuffer()
	n, oobn, flags, _, err := conn.ReadMsgUnix(body[:], oob)
	fds, cred, valid := parseAncillary(oob[:oobn])
	defer closeRights(fds)
	if err != nil {
		return ErrProtection
	}
	ok := valid && n == 1 && body[0] == 1 && flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) == 0 &&
		len(fds) == 1 && cred != nil && int(cred.Pid) == pid && cred.Uid == uid && freshIPSocket(fds[0]) && protect(fds[0])
	body[0] = 0
	if ok {
		body[0] = 1
	}
	if err := conn.SetWriteDeadline(time.Now().Add(protectionTimeout)); err != nil {
		return ErrProtection
	}
	n, err = conn.Write(body[:])
	if err != nil || n != 1 || !ok {
		return ErrProtection
	}
	return nil
}

// ProtectionClient serializes requests on the inherited channel. On any
// failure the channel is retired so a late acknowledgement cannot be
// mistaken for permission on another socket.
type ProtectionClient struct {
	mu   sync.Mutex
	conn *net.UnixConn
}

func NewProtectionClient(file *os.File) (*ProtectionClient, error) {
	conn, err := protectionConn(file)
	if err != nil {
		return nil, err
	}
	return &ProtectionClient{conn: conn}, nil
}

func (c *ProtectionClient) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
}

// Protect does not own fd. The caller must not connect/bind before a
// positive reply and must close fd if protection is denied or uncertain.
func (c *ProtectionClient) Protect(fd int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	conn := c.conn
	if conn == nil || fd < 0 {
		return ErrProtection
	}
	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
			c.conn = nil
		}
	}()
	if err := conn.SetDeadline(time.Now().Add(protectionTimeout)); err != nil {
		return ErrProtection
	}
	rights := syscall.UnixRights(fd)
	n, oobn, err := conn.WriteMsgUnix([]byte{1}, rights, nil)
	if err != nil || n != 1 || oobn != len(rights) {
		return ErrProtection
	}
	var body [1]byte
	oob := ancillaryBuffer()
	n, oobn, flags, _, err := conn.ReadMsgUnix(body[:], oob)
	fds, _, _ := parseAncillary(oob[:oobn])
	closeRights(fds)
	if err != nil || n != 1 || body[0] != 1 || oobn != 0 || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 {
		return ErrProtection
	}
	ok = true
	return nil
}
