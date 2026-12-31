package bridge

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSocks4Request(t *testing.T) {
	for _, tc := range []struct {
		host, user string
		remoteDNS bool
		want []byte
	}{
		{"192.0.2.3", "", false, []byte{4, 1, 0, 80, 192, 0, 2, 3, 0}},
		{"192.0.2.3", "u", true, []byte{4, 1, 0, 80, 192, 0, 2, 3, 'u', 0}},
		{"example.test", "u", true, append([]byte{4, 1, 0, 80, 0, 0, 0, 1, 'u', 0}, []byte("example.test\x00")...)},
	} {
		got, err := socks4Request(tc.host, 80, tc.user, tc.remoteDNS)
		if err != nil || !bytes.Equal(got, tc.want) {
			t.Fatalf("unexpected request: %v", err)
		}
	}
	for _, host := range []string{"::1", "0.0.0.1", "", "a..b", "-bad.test", "a/b", "a\x00b", strings.Repeat("x", 64)+".test"} {
		if _, err := socks4Request(host, 80, "", true); !errors.Is(err, errSocks4Target) {
			t.Fatalf("invalid target accepted")
		}
	}
	for _, user := range []string{"x\x00y", "x\ny", strings.Repeat("x", 256)} {
		if _, err := socks4Request("192.0.2.3", 80, user, false); !errors.Is(err, errSocks4Target) {
			t.Fatal("invalid user ID accepted")
		}
	}
	if _, err := socks4Request("example.test", 80, "", false); !errors.Is(err, errSocks4Target) {
		t.Fatal("SOCKS4 must not resolve domains")
	}
	if _, err := socks4Request("192.0.2.3", 0, "", false); !errors.Is(err, errSocks4Target) {
		t.Fatal("zero port accepted")
	}
}

func TestSocks4TCPExchange(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	want := []byte{4, 1, 0, 80, 0, 0, 0, 1, 'u', 0}
	want = append(want, []byte("example.test\x00")...)
	payload := []byte("synthetic application payload")
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5*time.Second))
		request := make([]byte, len(want))
		if _, err := io.ReadFull(conn, request); err != nil || !bytes.Equal(request, want) {
			done <- errors.New("incorrect wire request")
			return
		}
		// Split response across writes; the next bytes belong to payload.
		for _, part := range [][]byte{{0, 90}, {0, 0, 0, 0, 0, 0}} {
			if _, err := conn.Write(part); err != nil {
				done <- err
				return
			}
		}
		data := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, data); err != nil || !bytes.Equal(data, payload) {
			done <- errors.New("incorrect TCP payload")
			return
		}
		_, err = conn.Write(data)
		done <- err
	}()
	conn, err := net.DialTimeout("tcp4", listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := socks4Connect(ctx, conn, "example.test", 80, "u", true); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(3*time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, data); err != nil || !bytes.Equal(data, payload) {
		t.Fatal("no application echo")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSocks4RejectAndClose(t *testing.T) {
	for _, tc := range []struct {
		reply []byte
		want error
	}{
		{[]byte{0, 91, 0, 0, 0, 0, 0, 0}, errSocks4Rejected},
		{[]byte{0, 92, 0, 0, 0, 0, 0, 0}, errSocks4Rejected},
		{[]byte{4, 90, 0, 0, 0, 0, 0, 0}, errSocks4Handshake},
		{[]byte{0, 90}, errSocks4Handshake},
	} {
		client, server := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer server.Close()
			_ = server.SetDeadline(time.Now().Add(3*time.Second))
			var request [9]byte
			if _, err := io.ReadFull(server, request[:]); err == nil {
				_, _ = server.Write(tc.reply)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := socks4Connect(ctx, client, "192.0.2.3", 80, "", false)
		cancel()
		if !errors.Is(err, tc.want) {
			t.Errorf("unexpected rejection: %v", err)
		}
		if _, err := client.Write([]byte("x")); err == nil {
			t.Error("failed handshake left socket open")
		}
		<-done
	}
}

func TestSocks4Cancellation(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	received := make(chan struct{})
	go func() {
		var request [9]byte
		_, _ = io.ReadFull(server, request[:])
		close(received)
		cancel()
	}()
	if err := socks4Connect(ctx, client, "192.0.2.3", 80, "", false); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation not propagated: %v", err)
	}
	<-received
	if _, err := client.Write([]byte("x")); err == nil {
		t.Fatal("canceled handshake left socket open")
	}
}
