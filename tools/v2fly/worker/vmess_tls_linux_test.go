//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	core "github.com/v2fly/v2ray-core/v5"
	"github.com/v2fly/v2ray-core/v5/app/dispatcher"
	"github.com/v2fly/v2ray-core/v5/app/proxyman"
	vnet "github.com/v2fly/v2ray-core/v5/common/net"
	"github.com/v2fly/v2ray-core/v5/common/protocol"
	"github.com/v2fly/v2ray-core/v5/common/protocol/tls/cert"
	"github.com/v2fly/v2ray-core/v5/common/serial"
	"github.com/v2fly/v2ray-core/v5/dppass-workerproc"
	"github.com/v2fly/v2ray-core/v5/proxy/freedom"
	"github.com/v2fly/v2ray-core/v5/proxy/vmess"
	"github.com/v2fly/v2ray-core/v5/proxy/vmess/inbound"
	"github.com/v2fly/v2ray-core/v5/transport/internet"
	vtls "github.com/v2fly/v2ray-core/v5/transport/internet/tls"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/anypb"
)

// The upstream server enables SO_REUSEPORT even on ephemeral UDP
// sockets. Overlapping loopback associations can then receive each
// other's replies. Reserve one port per relay in the fixture process
// only. The standalone worker and Android binaries do not link this file.
func init() {
	err := internet.RegisterListenerController(func(network, _ string, fd uintptr) error {
		if strings.HasPrefix(network, "udp") {
			return syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, unix.SO_REUSEPORT, 0)
		}
		return nil
	})
	if err != nil { panic(err) }
}

func TestFixtureUDPPortIsolation(t *testing.T) {
	conn, err := internet.ListenSystemPacket(context.Background(), &net.UDPAddr{IP: net.IPv4(127,0,0,1)}, nil)
	if err != nil { t.Fatal(err) }
	defer conn.Close()
	other, err := internet.ListenSystemPacket(context.Background(), conn.LocalAddr(), nil)
	if err == nil {
		_ = other.Close()
		t.Fatal("duplicate fixture UDP bind was admitted")
	}
}

// Test-only launcher. Exec preserves the PID and inherited private fds.
// The actual candidate binary performs ordinary system-root verification.
// Nothing in the candidate accepts a CA path or changes its environment.
func TestVMessTLSLauncher(t *testing.T) {
	args := os.Args
	if len(args) != 7 || args[3] != "dppass-test-ca" {
		return
	}
	exe, ca, empty := args[4], args[5], args[6]
	if err := syscall.Exec(exe, []string{exe, "--data"},
		[]string{"SSL_CERT_FILE=" + ca, "SSL_CERT_DIR=" + empty}); err != nil {
		os.Exit(30)
	}
}

func vmessTLSServer(t *testing.T, host net.IP) (int, string, string) {
	t.Helper()
	ca, err := cert.Generate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign))
	if err != nil { t.Fatal(err) }
	leaf, err := cert.Generate(ca, cert.CommonName("example.test"), cert.DNSNames("example.test"))
	if err != nil { t.Fatal(err) }
	caPEM, _ := ca.ToPEM()
	leafPEM, leafKey := leaf.ToPEM()
	dir := t.TempDir()
	caFile := filepath.Join(dir, "root.pem")
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(caFile, caPEM, 0600); err != nil { t.Fatal(err) }
	if err := os.Mkdir(empty, 0700); err != nil { t.Fatal(err) }

	// The pinned core requires a concrete inbound port. Retry the
	// short bind/start interval if another process acquires it.
	for attempt := 0; attempt < 5; attempt++ {
		reservation, err := net.ListenTCP("tcp", &net.TCPAddr{IP: host})
		if err != nil { t.Fatal(err) }
		port := reservation.Addr().(*net.TCPAddr).Port
		_ = reservation.Close()
		tls := &vtls.Config{
			MinVersion: vtls.Config_TLS1_2,
			Certificate: []*vtls.Certificate{{Certificate: leafPEM, Key: leafKey}},
		}
		cfg := &core.Config{
			App: []*anypb.Any{
				serial.ToTypedMessage(&dispatcher.Config{}),
				serial.ToTypedMessage(&proxyman.InboundConfig{}),
				serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			},
			Inbound: []*core.InboundHandlerConfig{{
				ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
					Listen: vnet.NewIPOrDomain(vnet.IPAddress(host)),
					PortRange: vnet.SinglePortRange(vnet.Port(port)),
					StreamSettings: &internet.StreamConfig{
						ProtocolName: "tcp",
						SecurityType: serial.GetMessageType(tls),
						SecuritySettings: []*anypb.Any{serial.ToTypedMessage(tls)},
					},
				}),
				ProxySettings: serial.ToTypedMessage(&inbound.Config{
					SecureEncryptionOnly: true,
					User: []*protocol.User{{Account: serial.ToTypedMessage(&vmess.Account{
						Id: "00000000-0000-4000-8000-000000000001",
					})}},
				}),
			}},
			Outbound: []*core.OutboundHandlerConfig{{
				ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
			}},
		}
		instance, err := core.New(cfg)
		if err != nil { t.Fatal(err) }
		if err := instance.Start(); err != nil {
			_ = instance.Close()
			continue
		}
		t.Cleanup(func(){ _ = instance.Close() })
		return port, caFile, empty
	}
	t.Fatal("could not start loopback VMess TLS fixture")
	return 0, "", ""
}

func transformEcho(data []byte) {
	for i := range data { data[i] ^= 0x5a }
}

func tcpEchoFixture(t *testing.T, host net.IP, payloadLen int, hits *atomic.Int32) netip.AddrPort {
	t.Helper()
	l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: host})
	if err != nil { t.Fatal(err) }
	t.Cleanup(func(){ _ = l.Close() })
	go func(){
		for {
			c, err := l.AcceptTCP()
			if err != nil { return }
			go func(){
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10*time.Second))
				data := make([]byte, payloadLen)
				if _, err := io.ReadFull(c,data); err != nil { return }
				hits.Add(1)
				transformEcho(data)
				_, _ = c.Write(data)
			}()
		}
	}()
	a := l.Addr().(*net.TCPAddr).AddrPort()
	return netip.AddrPortFrom(a.Addr().Unmap(),a.Port())
}

func udpEchoFixture(t *testing.T, host net.IP, hits *atomic.Int32, mask byte) netip.AddrPort {
	t.Helper()
	l, err := net.ListenUDP("udp", &net.UDPAddr{IP: host})
	if err != nil {
		t.Fatal(err)
	}
	return serveUDPEcho(t, l, hits, mask)
}

// Share a port number across families. Blocking one destination must
// preserve the other, even when both use the same TUN input and port.
func dualUDPEchoFixture(t *testing.T, host, opposite net.IP, hits, mixedHits *atomic.Int32) netip.AddrPort {
	t.Helper()
	for attempt := 0; attempt < 5; attempt++ {
		first, err := net.ListenUDP("udp", &net.UDPAddr{IP: host})
		if err != nil {
			t.Fatal(err)
		}
		port := first.LocalAddr().(*net.UDPAddr).Port
		mixed, err := net.ListenUDP("udp", &net.UDPAddr{IP: opposite, Port: port})
		if err != nil {
			_ = first.Close()
			if !errors.Is(err, syscall.EADDRINUSE) {
				t.Fatal(err)
			}
			continue
		}
		serveUDPEcho(t, mixed, mixedHits, 0x24)
		return serveUDPEcho(t, first, hits, 0x5a)
	}
	t.Fatal("no shared loopback UDP port available")
	return netip.AddrPort{}
}

func serveUDPEcho(t *testing.T, l *net.UDPConn, hits *atomic.Int32, mask byte) netip.AddrPort {
	t.Helper()
	t.Cleanup(func(){ _ = l.Close() })
	go func(){
		data := make([]byte, 65535)
		for {
			n, addr, err := l.ReadFromUDP(data)
			if err != nil { return }
			hits.Add(1)
			for i := range data[:n] { data[i] ^= mask }
			_, _ = l.WriteToUDP(data[:n], addr)
		}
	}()
	a := l.LocalAddr().(*net.UDPAddr).AddrPort()
	return netip.AddrPortFrom(a.Addr().Unmap(),a.Port())
}

func startTLSWorker(t *testing.T, ctx context.Context, exe, ca, empty, name string, port int, calls *atomic.Int32) *workerproc.DataChannel {
	t.Helper()
	args := []string{"--data"}
	if ca != "" {
		launcher, err := os.Executable()
		if err != nil { t.Fatal(err) }
		args = []string{"-test.run=^TestVMessTLSLauncher$", "--", "dppass-test-ca", exe, ca, empty}
		exe = launcher
	}
	s, err := workerproc.New(exe,args)
	if err != nil { t.Fatal(err) }
	t.Cleanup(func(){ _ = s.Stop(context.Background()) })
	config := strings.Replace(fixture,"192.0.2.1","127.0.0.1",1)
	config = strings.Replace(config,"\"port\":443","\"port\":"+strconv.Itoa(port),1)
	config = strings.Replace(config,"example.test",name,1)
	ch, err := s.StartProtectedData(ctx,[]byte(config),func(int)bool{
		calls.Add(1)
		return true // host-only fixture, not Android VPN protection
	})
	if err != nil { t.Fatal(err) }
	return ch
}

func tlsSend(t *testing.T,ctx context.Context,c *workerproc.DataChannel,f workerproc.Frame) {
	t.Helper()
	if err := c.Send(ctx,f); err != nil { t.Fatal(err) }
}
func tlsReceive(t *testing.T,ctx context.Context,c *workerproc.DataChannel) workerproc.Frame {
	t.Helper()
	f,err := c.Receive(ctx)
	if err != nil { t.Fatal(err) }
	return f
}
func tlsOpen(t *testing.T,ctx context.Context,c *workerproc.DataChannel,kind workerproc.FrameKind,id uint32,target netip.AddrPort) {
	t.Helper()
	f,err := workerproc.OpenFrame(kind,id,target)
	if err != nil { t.Fatal(err) }
	tlsSend(t,ctx,c,f)
	got := tlsReceive(t,ctx,c)
	if got.Kind != workerproc.Opened || got.Flow != id { t.Fatal("flow was not admitted") }
}
func tlsClose(t *testing.T,ctx context.Context,c *workerproc.DataChannel,id uint32) {
	t.Helper()
	tlsSend(t,ctx,c,workerproc.Frame{Kind:workerproc.CloseFlow,Flow:id})
	for {
		f := tlsReceive(t,ctx,c)
		if f.Flow != id { t.Fatal("wrong flow during close") }
		if f.Kind == workerproc.CloseFlow { return }
		if f.Kind != workerproc.FinishTCP { t.Fatal("unexpected data during close") }
	}
}

func TestVMessTLSWorkerEcho(t *testing.T) {
	exe := os.Getenv("DPPASS_V2FLY_WORKER")
	if exe == "" { t.Fatal("candidate binary not provided") }
	host := net.IPv4(127, 0, 0, 1)
	port,ca,empty := vmessTLSServer(t, host)
	var tcpHits, udpHits atomic.Int32
	payload := bytes.Repeat([]byte{0x19,0x88,0x37,0x42}, 257)
	tcp := tcpEchoFixture(t, host, len(payload), &tcpHits)
	udp := udpEchoFixture(t, host, &udpHits, 0x5a)
	t.Run("trusted",func(t *testing.T){
		ctx,cancel := context.WithTimeout(context.Background(),15*time.Second)
		defer cancel()
		var calls atomic.Int32
		c := startTLSWorker(t,ctx,exe,ca,empty,"example.test",port,&calls)
		mux,err:=workerproc.NewParentMux(ctx,c)
		if err!=nil { t.Fatal(err) }
		defer mux.Close()
		stream,err:=mux.DialTCP(ctx,tcp)
		if err!=nil { t.Fatal(err) }
		defer stream.Close()
		if n,err:=stream.Write(ctx,payload); err!=nil || n!=len(payload) { t.Fatal("TCP write",n,err) }
		response:=make([]byte,len(payload))
		for pos:=0;pos<len(response); {
			end:=min(pos+127,len(response))
			n,err:=stream.Read(ctx,response[pos:end])
			if err!=nil { t.Fatal("TCP read",err) }
			pos+=n
		}
		want:=append([]byte(nil),payload...)
		transformEcho(want)
		if !bytes.Equal(response,want) || tcpHits.Load()!=1 { t.Fatal("TCP echo mismatch") }
		_=stream.Close()
		select { case <-stream.Done(): case <-ctx.Done(): t.Fatal(ctx.Err()) }
		association,err:=mux.DialUDP(ctx,udp)
		if err!=nil { t.Fatal(err) }
		defer association.Close()
		for _,size:=range []int{1,1200,workerproc.V2FlyMaxUDPData} {
			data:=bytes.Repeat([]byte{byte(size)},size)
			if err:=association.Send(ctx,data); err!=nil { t.Fatal(err) }
			reply,err:=association.Receive(ctx)
			transformEcho(data)
			if err!=nil || !bytes.Equal(reply,data) { t.Fatalf("UDP datagram mismatch (%d bytes): %v",size,err) }
		}
		_=association.Close()
		select { case <-association.Done(): case <-ctx.Done(): t.Fatal(ctx.Err()) }
		if udpHits.Load()!=3 || calls.Load()<2 { t.Fatal("missing real echo or socket protection") }
	})
	for _, tc:=range []struct{name,root,hostname string}{
		{"untrusted","","example.test"},
		{"wrong_name",ca,"other.test"},
	}{
		t.Run(tc.name,func(t *testing.T){
			ctx,cancel:=context.WithTimeout(context.Background(),15*time.Second)
			defer cancel()
			var calls atomic.Int32
			before:=tcpHits.Load()
			c:=startTLSWorker(t,ctx,exe,tc.root,empty,tc.hostname,port,&calls)
			tlsOpen(t,ctx,c,workerproc.OpenTCP,1,tcp)
			tlsSend(t,ctx,c,workerproc.Frame{Kind:workerproc.TCPData,Flow:1,Data:payload})
			f:=tlsReceive(t,ctx,c)
			if f.Kind!=workerproc.CloseFlow || f.Flow!=1 { t.Fatal("invalid TLS did not close the flow") }
			tlsSend(t,ctx,c,workerproc.Frame{Kind:workerproc.CloseFlow,Flow:1})
			if calls.Load()==0 || tcpHits.Load()!=before { t.Fatal("TLS negative test did not fail closed") }
		})
	}
}

// A fixture-only shell launcher injects a temporary test CA, then execs
// the pinned worker without changing its PID or inherited descriptors.
// The production launcher does not accept a CA path.
func xrayFixtureLauncher(t *testing.T, exe, ca, empty string) string {
	t.Helper()
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }
	path := filepath.Join(t.TempDir(), "worker-fixture")
	script := "#!/bin/sh\nexport SSL_CERT_FILE=" + quote(ca) +
		"\nexport SSL_CERT_DIR=" + quote(empty) + "\nexec " + quote(exe) + " --data\n"
	if err := os.WriteFile(path, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestXrayToRealV2Fly(t *testing.T) {
	exe := os.Getenv("DPPASS_V2FLY_WORKER")
	bridge := os.Getenv("DPPASS_XRAY_FIXTURE")
	if exe == "" || bridge == "" {
		t.Fatal("separate fixture binaries not provided")
	}
	v4, v6 := net.IPv4(127, 0, 0, 1), net.IPv6loopback
	t.Run("ipv4", func(t *testing.T) { checkRealEngines(t, exe, bridge, v4, v6) })
	t.Run("ipv6", func(t *testing.T) { checkRealEngines(t, exe, bridge, v6, v4) })
}

func checkRealEngines(t *testing.T, exe, bridge string, host, opposite net.IP) {
	t.Helper()
	port, ca, empty := vmessTLSServer(t, host)
	var tcpHits, udpHits, otherHits, mixedHits atomic.Int32
	tcp := tcpEchoFixture(t, host, 1028, &tcpHits)
	udp := dualUDPEchoFixture(t, host, opposite, &udpHits, &mixedHits)
	other := udpEchoFixture(t, host, &otherHits, 0x37)
	launcher := xrayFixtureLauncher(t, exe, ca, empty)
	for _, tc := range []struct {
		mode, worker                               string
		tcpDelta, udpDelta, otherDelta, mixedDelta int32
	}{
		// Three ordinary generations plus one TCP and one UDP delivery
		// per engine after clearing the TUN dispatcher block.
		// A shared V2Fly TUN socket also reaches each UDP server twice.
		{"trusted", launcher, 5, 13, 2, 2},
		{"denied", launcher, 0, 0, 0, 0},
		{"untrusted", exe, 0, 0, 0, 0},
		{"xray-denied", exe, 0, 0, 0, 0},
		{"xray-untrusted", exe, 0, 0, 0, 0},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
			defer cancel()
			beforeTCP, beforeUDP, beforeOther := tcpHits.Load(), udpHits.Load(), otherHits.Load()
			beforeMixed := mixedHits.Load()
			cmd := exec.CommandContext(ctx, bridge, "-test.v", "-test.run=^TestWorkerOutboundRealV2Fly$", "-test.timeout=30s")
			cmd.Env = []string{
				"DPPASS_FIXTURE_WORKER=" + tc.worker,
				"DPPASS_FIXTURE_SERVER_IP=" + host.String(),
				"DPPASS_FIXTURE_MODE=" + tc.mode,
				"DPPASS_FIXTURE_TCP_PORT=" + strconv.Itoa(int(tcp.Port())),
				"DPPASS_FIXTURE_UDP_PORT=" + strconv.Itoa(int(udp.Port())),
				"DPPASS_FIXTURE_OTHER_PORT=" + strconv.Itoa(int(other.Port())),
				"DPPASS_FIXTURE_VM_PORT=" + strconv.Itoa(port),
			}
			if tc.mode == "trusted" || tc.mode == "xray-denied" {
				// Process-local trust for Xray's comparison generation only.
				cmd.Env = append(cmd.Env, "SSL_CERT_FILE="+ca, "SSL_CERT_DIR="+empty)
			}
			out, err := cmd.CombinedOutput()
			t.Log(string(out))
			if err != nil {
				t.Fatal("separate Xray fixture failed", err)
			}
			got := [4]int32{tcpHits.Load() - beforeTCP, udpHits.Load() - beforeUDP, otherHits.Load() - beforeOther, mixedHits.Load() - beforeMixed}
			want := [4]int32{tc.tcpDelta, tc.udpDelta, tc.otherDelta, tc.mixedDelta}
			if got != want {
				t.Fatalf("unexpected real target traffic (TCP, UDP, other port, other family): got %v want %v", got, want)
			}
		})
	}
}

// A server can probe a larger path MTU than the candidate supports.
// Ignore just that packet, then deliver both subsequent replies over
// the original VMess association, without redialling or truncation.
func TestVMessUDPDownlinkBound(t *testing.T) {
	exe := os.Getenv("DPPASS_V2FLY_WORKER")
	if exe == "" {
		t.Fatal("candidate binary not provided")
	}
	host := net.IPv4(127, 0, 0, 1)
	port, ca, empty := vmessTLSServer(t, host)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	var calls atomic.Int32
	c := startTLSWorker(t, ctx, exe, ca, empty, "example.test", port, &calls)
	mux, err := workerproc.NewParentMux(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: host})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	deadline, _ := ctx.Deadline()
	if err := server.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	assoc, err := mux.DialUDP(ctx, server.LocalAddr().(*net.UDPAddr).AddrPort())
	if err != nil {
		t.Fatal(err)
	}
	defer assoc.Close()
	var peer netip.AddrPort
	for i, size := range []int{candidateUDPMax, 1} {
		if err := assoc.Send(ctx, []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		var q [2]byte
		n, from, err := server.ReadFromUDPAddrPort(q[:])
		if err != nil || n != 1 || q[0] != byte(i) {
			t.Fatalf("unexpected UDP request %d: %v", i, err)
		}
		if i == 0 {
			peer = from
			if _, err := server.WriteToUDPAddrPort(bytes.Repeat([]byte{0xee}, candidateUDPMax+1), peer); err != nil {
				t.Fatal(err)
			}
		} else if from != peer {
			t.Fatal("UDP association changed after oversized reply")
		}
		want := bytes.Repeat([]byte{byte(0x51 + i)}, size)
		if _, err := server.WriteToUDPAddrPort(want, peer); err != nil {
			t.Fatal(err)
		}
		got, err := assoc.Receive(ctx)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("UDP reply after oversize: got %d bytes, want %d: %v", len(got), size, err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("expected one protected connection, got %d", calls.Load())
	}
}
