//go:build linux

package bridge

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// answerTo — ответ DNS на запрос q: тот же id и вопрос, флаг QR.
func answerTo(q []byte) []byte {
	a := append([]byte(nil), q...)
	a[2] |= 0x80
	return a
}

func serveProbeUDP(t *testing.T, pc net.PacketConn, reply func([]byte) []byte) {
	t.Helper()
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if a := reply(buf[:n]); a != nil {
				_, _ = pc.WriteTo(a, from)
			}
		}
	}()
}

func serveProbeTCP(t *testing.T, l net.Listener, reply func([]byte) []byte) {
	t.Helper()
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				var n uint16
				if binary.Read(c, binary.BigEndian, &n) != nil {
					return
				}
				q := make([]byte, n)
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				a := reply(q)
				_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...))
			}()
		}
	}()
}
