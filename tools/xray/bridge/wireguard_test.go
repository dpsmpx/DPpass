//go:build linux

package bridge

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// The echo services exist only inside the server's userspace WireGuard stack.
// A direct socket cannot reach them. The outer WireGuard endpoint is loopback.
func TestWireGuardProxyCarriesTCPAndUDPThroughProtectedSocket(t *testing.T) {
	setup(t)
	serverIPs := []netip.Addr{netip.MustParseAddr("10.214.0.1"), netip.MustParseAddr("fd00:214::1")}
	const client4, client6 = "10.214.0.2", "fd00:214::2"
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverTun, serverNet, err := netstack.CreateNetTUN(serverIPs, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	server := device.NewDevice(serverTun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(server.Close)
	serverConfig := fmt.Sprintf("private_key=%x\npublic_key=%x\nallowed_ip=%s/32\nallowed_ip=%s/128\n", serverKey.Bytes(), clientKey.PublicKey().Bytes(), client4, client6)
	if err := server.IpcSet(serverConfig); err != nil {
		t.Fatalf("configure WireGuard peer: %v", err)
	}
	if err := server.Up(); err != nil {
		t.Fatalf("start WireGuard peer: %v", err)
	}
	serverState, err := server.IpcGet()
	if err != nil {
		t.Fatalf("read WireGuard peer state: %v", err)
	}
	var port string
	for line := range strings.SplitSeq(serverState, "\n") {
		if value, ok := strings.CutPrefix(line, "listen_port="); ok {
			port = value
			break
		}
	}
	if port == "" || port == "0" {
		t.Fatal("WireGuard peer has no listen port")
	}
	config := []byte(fmt.Sprintf(`{
		"log":{"loglevel":"none"}, "stats":{},
		"policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
		"outbounds":[{"tag":"proxy","protocol":"wireguard","settings":{
			"secretKey":%q, "address":[%q,%q], "noKernelTun":true, "mtu":1420,
			"peers":[{"publicKey":%q,"endpoint":%q,"allowedIPs":["0.0.0.0/0","::/0"]}]
		}}]
	}`, base64.StdEncoding.EncodeToString(clientKey.Bytes()), client4, client6,
		base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()), "127.0.0.1:"+port))

	var targets []xnet.Destination
	for _, ip := range serverIPs {
		tcp, err := serverNet.ListenTCPAddrPort(netip.AddrPortFrom(ip, 0))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tcp.Close() })
		udp, err := serverNet.ListenUDPAddrPort(netip.AddrPortFrom(ip, 0))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = udp.Close() })
		for _, endpoint := range []struct{ network, address string }{{"tcp", tcp.Addr().String()}, {"udp", udp.LocalAddr().String()}} {
			dest, err := xnet.ParseDestination(endpoint.network + ":" + endpoint.address)
			if err != nil {
				t.Fatal(err)
			}
			targets = append(targets, dest)
		}
		go func() {
			for {
				c, err := tcp.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(10 * time.Second))
					_, _ = io.Copy(c, c)
				}()
			}
		}()
		go func() {
			var buf [1500]byte
			for {
				n, from, err := udp.ReadFrom(buf[:])
				if err != nil {
					return
				}
				_, _ = udp.WriteTo(buf[:n], from)
			}
		}()
	}

	exchange := func(target xnet.Destination, timeout time.Duration) error {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		c, err := core.Dial(ctx, current, target)
		if err != nil {
			return err
		}
		// The in-process Xray client does not implement SetDeadline.
		closeConn := sync.OnceFunc(func() { _ = c.Close() })
		defer closeConn()
		stop := context.AfterFunc(ctx, closeConn)
		defer stop()
		for _, size := range []int{32, 512, 1200} {
			msg := bytes.Repeat([]byte{byte(size)}, size)
			if _, err := c.Write(msg); err != nil {
				return err
			}
			got := make([]byte, size+1)
			var n int
			if target.Network == xnet.Network_UDP {
				n, err = c.Read(got)
			} else {
				n, err = io.ReadFull(c, got[:size])
			}
			if err != nil {
				return err
			}
			if !bytes.Equal(got[:n], msg) {
				return fmt.Errorf("reply differs: sent %d bytes, received %d", len(msg), n)
			}
		}
		return nil
	}
	for _, tc := range []struct {
		name  string
		allow bool
	}{
		{"protected", true},
		{"refused", false},
		{"restart", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "restart" {
				// The same peer rate-limits new handshakes and quantizes their timestamps.
				time.Sleep(2 * device.HandshakeInitationRate)
			}
			p := &recorder{allow: tc.allow, fds: make(chan int, 16)}
			if err := Start(config, NoTun, p); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := Stop(); err != nil {
					t.Error(err)
				}
			})
			if tc.allow {
				for _, target := range targets {
					if err := exchange(target, 5*time.Second); err != nil {
						t.Errorf("WireGuard %s: %v", target, err)
					}
				}
			} else if err := exchange(targets[1], time.Second); err == nil {
				t.Fatal("WireGuard returned a UDP response after protection was refused")
			}
			select {
			case <-p.fds:
			default:
				t.Fatal("WireGuard never asked to protect the outer socket")
			}
		})
	}
}
