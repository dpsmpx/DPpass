//go:build linux

package workerproc

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"io"
	"os"
	"os/exec"
	"syscall"
)

const VerifiedExecutableFD = 5
const maxExecutableBytes = 64 << 20

// NewVerifiedWorkerSession is for a trusted platform manifest, never
// imported profile data. The file must be a non-writable executable ELF
// in a platform-owned immutable directory. Hash and exec use the same
// open inode; a rename of the path cannot substitute a different image.
func NewVerifiedWorkerSession(executable string, digest []byte) (*ProtectedWorkerSession, error) {
	if len(digest) != sha256.Size {
		return nil, ErrStart
	}
	s, err := New(executable, []string{"--verified-data"})
	if err != nil { return nil, err }
	var expected [sha256.Size]byte
	copy(expected[:], digest)
	s.prepareExecutable = func(ctx context.Context, cmd *exec.Cmd) (io.Closer, error) {
		if len(cmd.ExtraFiles) != VerifiedExecutableFD-3 {
			return nil, ErrStart
		}
		file, err := openVerifiedExecutable(ctx, executable, expected)
		if err != nil { return nil, err }
		cmd.ExtraFiles = append(cmd.ExtraFiles, file)
		cmd.Path = "/proc/self/fd/5"
		return file, nil
	}
	return &ProtectedWorkerSession{supervisor: s}, nil
}

// NewVerifiedPersonalVpnSupervisor uses fd 3 for mandatory protection
// and fd 4 for the exact verified executable. Only the dedicated personal
// VPN worker understands this fixed argument; no data channel is inherited.
func NewVerifiedPersonalVpnSupervisor(executable string, digest []byte) (*Supervisor,error) {
	if len(digest)!=sha256.Size { return nil,ErrStart }
	s,err:=New(executable,[]string{"--verified-protected-egress"})
	if err!=nil { return nil,err }
	var expected [sha256.Size]byte
	copy(expected[:],digest)
	s.prepareExecutable=func(ctx context.Context,cmd *exec.Cmd)(io.Closer,error){
		if len(cmd.ExtraFiles)!=1 { return nil,ErrStart }
		file,err:=openVerifiedExecutable(ctx,executable,expected)
		if err!=nil {return nil,err}
		cmd.ExtraFiles=append(cmd.ExtraFiles,file)
		cmd.Path="/proc/self/fd/4"
		return file,nil
	}
	return s,nil
}

func openVerifiedExecutable(ctx context.Context, path string, expected [sha256.Size]byte) (*os.File, error) {
	if ctx.Err() != nil { return nil, ErrStart }
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil { return nil, ErrStart }
	f := os.NewFile(uintptr(fd), "verified-worker")
	ok := false
	defer func(){ if !ok { _ = f.Close() } }()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || !protectedImageMode(st) ||
		st.Mode().Perm()&0111 == 0 || st.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 ||
		st.Size() < 4 || st.Size() > maxExecutableBytes {
		return nil, ErrStart
	}
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil || magic != [4]byte{0x7f,'E','L','F'} {
		return nil, ErrStart
	}
	h := sha256.New()
	_, _ = h.Write(magic[:])
	n, err := io.Copy(h, io.LimitReader(f, maxExecutableBytes))
	after, statErr := f.Stat()
	if err != nil || statErr != nil || n+4 != st.Size() || after.Size() != st.Size() ||
		after.Mode() != st.Mode() || !after.ModTime().Equal(st.ModTime()) ||
		subtle.ConstantTimeCompare(h.Sum(nil), expected[:]) != 1 || ctx.Err() != nil {
		return nil, ErrStart
	}
	ok = true
	return f, nil
}

// Android extracts native libraries with owner-write permission for the
// installer (root/system), but not for the app UID. Never allow the
// current process, group or other users to write the executable.
func protectedImageMode(st os.FileInfo) bool {
	mode := st.Mode().Perm()
	if mode&0022 != 0 { return false }
	if mode&0200 == 0 { return true }
	raw, ok := st.Sys().(*syscall.Stat_t)
	return ok && raw.Uid != uint32(os.Geteuid()) && (raw.Uid == 0 || raw.Uid == 1000)
}
