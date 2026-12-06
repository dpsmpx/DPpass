package bridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

var (
	errSocks4Target = errors.New("SOCKS4: неподдерживаемое назначение или user ID")
	errSocks4Handshake = errors.New("SOCKS4: ошибка согласования")
	errSocks4Rejected = errors.New("SOCKS4: сервер отклонил CONNECT")
)

const socks4HandshakeLimit = 10 * time.Second

// socks4Request implements only CONNECT. DNS names are sent to the proxy
// only in explicitly selected SOCKS4a mode; there is no local resolution.
func socks4Request(host string, port uint16, userID string, remoteDNS bool) ([]byte, error) {
	if port == 0 || len(userID) > 255 {
		return nil, errSocks4Target
	}
	for i := 0; i < len(userID); i++ {
		if userID[i] < 0x20 || userID[i] > 0x7e {
			return nil, errSocks4Target
		}
	}
	var address [4]byte
	var domain string
	if ip, err := netip.ParseAddr(host); err == nil {
		if !ip.Is4() {
			return nil, errSocks4Target
		}
		address = ip.As4()
		// 0.0.0.x is reserved for the SOCKS4a extension.
		if address[0] == 0 && address[1] == 0 && address[2] == 0 {
			return nil, errSocks4Target
		}
	} else {
		if !remoteDNS || !socks4Domain(host) {
			return nil, errSocks4Target
		}
		address = [4]byte{0, 0, 0, 1}
		domain = host
	}
	request := make([]byte, 8, 8+len(userID)+1+len(domain)+1)
	request[0], request[1] = 4, 1
	binary.BigEndian.PutUint16(request[2:4], port)
	copy(request[4:8], address[:])
	request = append(request, userID...)
	request = append(request, 0)
	if domain != "" {
		request = append(request, domain...)
		request = append(request, 0)
	}
	return request, nil
}

func socks4Domain(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// socks4Connect takes ownership of an already connected socket on failure.
// The caller, not this function, owns protected dialing and routing.
// Success leaves the same socket open for application TCP payload.
func socks4Connect(ctx context.Context, conn net.Conn, host string, port uint16, userID string, remoteDNS bool) error {
	if conn == nil {
		return errSocks4Handshake
	}
	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()
	request, err := socks4Request(host, port, userID, remoteDNS)
	if err != nil {
		return err
	}
	defer clear(request)
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(socks4HandshakeLimit)
	if d, exists := ctx.Deadline(); exists && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return errSocks4Handshake
	}
	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stop()
	if _, err := io.Copy(conn, bytes.NewReader(request)); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errSocks4Handshake
	}
	var reply [8]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errSocks4Handshake
	}
	if reply[0] != 0 {
		return errSocks4Handshake
	}
	if reply[1] != 90 {
		return errSocks4Rejected
	}
	if !stop() || ctx.Err() != nil {
		return context.Canceled
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return errSocks4Handshake
	}
	ok = true
	return nil
}
