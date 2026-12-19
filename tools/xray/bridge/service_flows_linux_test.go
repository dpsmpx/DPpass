//go:build linux

package bridge

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func TestServiceAdmissionLiveSocks(t *testing.T) {
	setup(t)
	SetConnTracking(false)
	echo := func() int {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil { t.Fatal(err) }
		t.Cleanup(func(){ listener.Close() })
		go func(){
			for {
				c, err := listener.Accept()
				if err != nil { return }
				go func(){ defer c.Close(); io.Copy(c,c) }()
			}
		}()
		return listener.Addr().(*net.TCPAddr).Port
	}
	first, second := echo(), echo()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	config := cfg(fmt.Sprintf(`{"tag":"dppass:local","listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"password","accounts":[{"user":"test","pass":"test"}],"udp":true}}`, port))
	initial := []byte(fmt.Sprintf("v1\t0\t1\tlocal\n-\t127.0.0.1/32\ttcp\t%d", first))
	for _, invalid := range [][]byte{
		nil,
		[]byte("v1\t1\t2\tlocal"),
		[]byte("v1\t0\t1\ttun"),
		[]byte("v1\t0\t1\tlocal\n-\t0.0.0.0/0\t-\t-"),
	} {
		if err := StartWithServiceAdmission(config, NoTun, nil, invalid); err == nil {
			t.Fatal("invalid initial policy allowed startup")
		}
	}
	if err := StartWithServiceAdmission(config, NoTun, nil, initial); err != nil { t.Fatal(err) }
	connect := func(target int) (net.Conn, error) {
		c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
		if err != nil { return nil, err }
		c.SetDeadline(time.Now().Add(3*time.Second))
		fail := func(err error)(net.Conn,error){ c.Close(); return nil,err }
		handshake := func(msg, expected []byte) error {
			if _, err := c.Write(msg); err != nil { return err }
			reply := make([]byte,len(expected))
			if _, err := io.ReadFull(c,reply); err != nil { return err }
			if !bytes.Equal(reply,expected) { return fmt.Errorf("SOCKS handshake rejected") }
			return nil
		}
		if err := handshake([]byte{5,1,2}, []byte{5,2}); err != nil { return fail(err) }
		if err := handshake([]byte{1,4,'t','e','s','t',4,'t','e','s','t'}, []byte{1,0}); err != nil { return fail(err) }
		if _, err := c.Write([]byte{5,1,0,1,127,0,0,1,byte(target>>8),byte(target)}); err != nil { return fail(err) }
		head := make([]byte,4)
		if _, err := io.ReadFull(c,head); err != nil { return fail(err) }
		if head[0] != 5 || head[1] != 0 { return fail(fmt.Errorf("SOCKS connect rejected")) }
		size := 0
		switch head[3] { case 1: size=4; case 4: size=16; default: return fail(fmt.Errorf("unexpected SOCKS address")) }
		if _, err := io.ReadFull(c,make([]byte,size+2)); err != nil { return fail(err) }
		return c,nil
	}
	exchange := func(c net.Conn) error {
		c.SetDeadline(time.Now().Add(3*time.Second))
		msg := []byte("service-admission-echo")
		if _, err := c.Write(msg); err != nil { return err }
		got := make([]byte,len(msg))
		if _, err := io.ReadFull(c,got); err != nil { return err }
		if !bytes.Equal(msg,got) { return fmt.Errorf("wrong echo") }
		return nil
	}
	// The first connection after startup already sees the saved policy;
	// no separate SetServiceAdmission call is needed to deny it.
	if c, err := connect(first); err == nil {
		defer c.Close()
		if err := exchange(c); err == nil { t.Fatal("initial denied flow exchanged data") }
	}
	allowed, err := connect(second)
	if err != nil { t.Fatal(err) }
	if err := exchange(allowed); err != nil { allowed.Close(); t.Fatal("initial allowed flow", err) }
	allowed.Close()
	if err := SetServiceAdmission([]byte("v1\t1\t2\tlocal")); err != nil { t.Fatal(err) }
	a, err := connect(first)
	if err != nil { t.Fatal(err) }
	defer a.Close()
	b, err := connect(second)
	if err != nil { t.Fatal(err) }
	defer b.Close()
	if err := exchange(a); err != nil { t.Fatal("before block",err) }
	if err := exchange(b); err != nil { t.Fatal("other before block",err) }
	if err := SetServiceAdmission([]byte(fmt.Sprintf("v1\t2\t3\tlocal\n-\t127.0.0.1/32\ttcp\t%d",first))); err != nil { t.Fatal(err) }
	if err := exchange(a); err == nil { t.Fatal("existing denied flow still exchanges data") } else if ne, ok := err.(net.Error); ok && ne.Timeout() { t.Fatal("denied flow hung instead of closing", err) }
	if err := exchange(b); err != nil { t.Fatal("unrelated flow was interrupted", err) }
	if c, err := connect(first); err == nil {
		defer c.Close()
		if err := exchange(c); err == nil { t.Fatal("new denied flow still exchanges data") }
	}
	if err := SetServiceAdmission([]byte("v1\t3\t4\tlocal")); err != nil { t.Fatal(err) }
	c, err := connect(first)
	if err != nil { t.Fatal(err) }
	defer c.Close()
	if err := exchange(c); err != nil { t.Fatal("new flow after clear", err) }
}
