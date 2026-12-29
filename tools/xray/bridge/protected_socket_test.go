//go:build linux

package bridge

import (
	"syscall"
	"testing"
)

// После Stop номер дескриптора может получить другой сокет.
func checkProtectedSocketAfterStop(t *testing.T, protector *recorder) func() {
	t.Helper()
	if n := len(protector.fds); n != 1 {
		t.Fatalf("ожидался один защищённый сокет, получено %d", n)
	}
	fd := <-protector.fds
	var socket syscall.Stat_t
	if err := syscall.Fstat(fd, &socket); err != nil {
		t.Fatal(err)
	}
	return func() {
		var after syscall.Stat_t
		if syscall.Fstat(fd, &after) == nil && after.Dev == socket.Dev && after.Ino == socket.Ino {
			t.Error("после Stop остаётся открытым внешний сокет")
		}
	}
}
