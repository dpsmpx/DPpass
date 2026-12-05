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
    "net"
    "net/netip"
    "os"
    "os/exec"
    "testing"
    "time"

    "github.com/xtls/xray-core/core"
    "github.com/xtls/xray-core/infra/conf/serial"
    "golang.zx2c4.com/wireguard/conn"
    "golang.zx2c4.com/wireguard/device"
    "golang.zx2c4.com/wireguard/tun/netstack"
)

// D-155: upstream experiment in a disposable process. The ordinary
// bridge still refuses this inbound. Only synthetic loopback echo is
// reachable; no remote targets or real subscriptions.
func TestPersonalVpnInboundLoopback(t *testing.T) {
    if os.Getenv("DPPASS_TEST_WG_INBOUND_CHILD") != "1" {
        ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
        defer cancel()
        cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPersonalVpnInboundLoopback$", "-test.timeout=40s")
        cmd.Env = append(os.Environ(), "DPPASS_TEST_WG_INBOUND_CHILD=1")
        if output, err := cmd.CombinedOutput(); err != nil {
            t.Fatalf("isolated inbound fixture failed: %v\n%s", err, output)
        }
        return
    }

    server, err := ecdh.X25519().GenerateKey(rand.Reader)
    if err != nil { t.Fatal(err) }
    client, err := ecdh.X25519().GenerateKey(rand.Reader)
    if err != nil { t.Fatal(err) }

    tcp, err := net.Listen("tcp4", "127.0.0.1:0")
    if err != nil { t.Fatal(err) }
    defer tcp.Close()
    udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127,0,0,1)})
    if err != nil { t.Fatal(err) }
    defer udp.Close()
    go func() {
        for {
            c, err := tcp.Accept()
            if err != nil { return }
            go func() {
                defer c.Close()
                _ = c.SetDeadline(time.Now().Add(10*time.Second))
                _, _ = io.Copy(c, c)
            }()
        }
    }()
    go func() {
        buf := make([]byte,1500)
        for {
            n, addr, err := udp.ReadFromUDP(buf)
            if err != nil { return }
            _, _ = udp.WriteToUDP(buf[:n], addr)
        }
    }()
    probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127,0,0,1)})
    if err != nil { t.Fatal(err) }
    port := probe.LocalAddr().(*net.UDPAddr).Port
    if err := probe.Close(); err != nil { t.Fatal(err) }
    const clientIP = "10.214.128.2"
    const fixtureIP = "192.0.2.10"
    tcpPort := tcp.Addr().(*net.TCPAddr).Port
    udpPort := udp.LocalAddr().(*net.UDPAddr).Port
    // First prove production policy has not been broadened. This raw
    // document is subsequently used only by the child process.
    config := []byte(fmt.Sprintf(`{
      "log":{"loglevel":"none"},
      "inbounds":[{"tag":"personal-vpn-lab","listen":"127.0.0.1","port":%d,"protocol":"wireguard",
        "settings":{"secretKey":%q,"address":["10.214.128.1"],"noKernelTun":true,"mtu":1420,
          "peers":[{"publicKey":%q,"allowedIPs":["10.214.128.2/32"],"email":"peer-2"}]}}],
      "outbounds":[{"tag":"block","protocol":"blackhole"},
        {"tag":"echo-tcp","protocol":"freedom","settings":{"redirect":%q,"finalRules":[{"action":"allow","ip":["127.0.0.1/32"],"port":"%d","network":"tcp"},{"action":"block"}]}},
        {"tag":"echo-udp","protocol":"freedom","settings":{"redirect":%q,"finalRules":[{"action":"allow","ip":["127.0.0.1/32"],"port":"%d","network":"udp"},{"action":"block"}]}}],
      "routing":{"domainStrategy":"AsIs","rules":[
        {"type":"field","inboundTag":["personal-vpn-lab"],"ip":["192.0.2.10/32"],"port":"%d","network":"tcp","outboundTag":"echo-tcp"},
        {"type":"field","inboundTag":["personal-vpn-lab"],"ip":["192.0.2.10/32"],"port":"%d","network":"udp","outboundTag":"echo-udp"}]}
    }`,port,base64.StdEncoding.EncodeToString(server.Bytes()),base64.StdEncoding.EncodeToString(client.PublicKey().Bytes()),
        tcp.Addr().String(),tcpPort,udp.LocalAddr().String(),udpPort,tcpPort,udpPort))
    if _, _, err := build(config); err == nil || kindOf(t,err) != KindConfig {
        t.Fatal("ordinary bridge did not reject laboratory inbound")
    }
    jc, err := serial.DecodeJSONConfig(bytes.NewReader(config))
    if err != nil { t.Fatal("fixture JSON rejected") }
    cfg, err := jc.Build()
    if err != nil { t.Fatal("fixture config rejected") }
    instance, err := core.New(cfg)
    if err != nil { t.Fatal("fixture core creation failed") }
    instanceOpen := true
    defer func() { if instanceOpen { _ = instance.Close() } }()
    if err := instance.Start(); err != nil { t.Fatal("fixture core start failed") }

    tun, network, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(clientIP)}, nil, 1420)
    if err != nil { t.Fatal(err) }
    peer := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent,""))
    peerOpen := true
    defer func() { if peerOpen { peer.Close() } }()
    if err := peer.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\nendpoint=127.0.0.1:%d\nallowed_ip=192.0.2.10/32\n",
        client.Bytes(), server.PublicKey().Bytes(), port)); err != nil { t.Fatal("fixture peer config failed") }
    if err := peer.Up(); err != nil { t.Fatal("fixture peer start failed") }

    ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
    defer cancel()
    c, err := network.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(netip.MustParseAddr(fixtureIP), uint16(tcpPort)))
    if err != nil { t.Fatal("authenticated TCP handshake failed",err) }
    defer c.Close()
    msg := []byte("dppass-personal-vpn-fixture")
    if err := c.SetDeadline(time.Now().Add(5*time.Second)); err != nil { t.Fatal(err) }
    if _, err := c.Write(msg); err != nil { t.Fatal(err) }
    got := make([]byte,len(msg))
    if _, err := io.ReadFull(c,got); err != nil || !bytes.Equal(got,msg) { t.Fatal("TCP echo failed",err) }
    _ = c.Close()

    u, err := network.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(netip.MustParseAddr(fixtureIP),uint16(udpPort)))
    if err != nil { t.Fatal(err) }
    defer u.Close()
    if err := u.SetDeadline(time.Now().Add(5*time.Second)); err != nil { t.Fatal(err) }
    if _, err := u.Write(msg); err != nil { t.Fatal(err) }
    if n, err := u.Read(got); err != nil || n != len(msg) || !bytes.Equal(got,msg) { t.Fatal("UDP echo failed",err) }
    _ = u.Close()
    peer.Close()
    peerOpen = false
    if err := instance.Close(); err != nil { t.Fatal("fixture core stop failed") }
    instanceOpen = false
    rebound, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127,0,0,1),Port:port})
    if err != nil { t.Fatal("listener not released after successful stop") }
    _ = rebound.Close()
}
