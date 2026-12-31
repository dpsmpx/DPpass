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
    "os"
    "strconv"
    "strings"
    "testing"
    "time"

    "github.com/miekg/dns"
    "golang.zx2c4.com/wireguard/conn"
    "golang.zx2c4.com/wireguard/device"
    "golang.zx2c4.com/wireguard/tun/netstack"
)

// Driven by the JVM relay integration test only. Stdout/stdin carry public
// fixture parameters; the encrypted packets use UDP, never the control pipe.
func TestPersonalVpnRelayExternalFixture(t *testing.T) {
    if os.Getenv("DPPASS_RELAY_FIXTURE_CHILD") != "1" {
        t.Skip("requires JVM relay driver")
    }
    clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
    if err != nil { t.Fatal("client key generation") }
    serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
    if err != nil { t.Fatal("server key generation") }
    clientIP := netip.MustParseAddr("10.214.128.2")
    serverIP := netip.MustParseAddr("10.214.128.1")
    ct, cn, err := netstack.CreateNetTUN([]netip.Addr{clientIP}, nil, 1420)
    if err != nil { t.Fatal("client TUN") }
    c := device.NewDevice(ct, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
    defer c.Close()
    st, sn, err := netstack.CreateNetTUN([]netip.Addr{serverIP}, nil, 1420)
    if err != nil { t.Fatal("server TUN") }
    s := device.NewDevice(st, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
    defer s.Close()
    if c.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\nallowed_ip=%s/32\n",
        clientKey.Bytes(), serverKey.PublicKey().Bytes(), serverIP)) != nil ||
        s.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\nallowed_ip=%s/32\n",
        serverKey.Bytes(), clientKey.PublicKey().Bytes(), clientIP)) != nil {
        t.Fatal("fixture peer configuration")
    }
    if c.Up() != nil || s.Up() != nil { t.Fatal("fixture peer startup") }
    portOf := func(d *device.Device) int {
        state, err := d.IpcGet()
        if err != nil { t.Fatal("fixture listener state") }
        for _, line := range strings.Split(state, "\n") {
            if v, ok := strings.CutPrefix(line, "listen_port="); ok {
                p, err := strconv.Atoi(v)
                if err == nil && p > 0 && p <= 65535 { return p }
            }
        }
        t.Fatal("fixture listener port missing")
        return 0
    }
    cp, sp := portOf(c), portOf(s)
    fmt.Printf("READY %d %d %s %s\n", cp, sp,
        base64.StdEncoding.EncodeToString(clientKey.PublicKey().Bytes()),
        base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()))
    var cb, sb int
    if _, err := fmt.Fscan(os.Stdin, &cb, &sb); err != nil ||
        cb < 1 || cb > 65535 || sb < 1 || sb > 65535 || cb == sb ||
        cb == cp || cb == sp || sb == cp || sb == sp {
        t.Fatal("invalid fixture relay ports")
    }
    if c.IpcSet(fmt.Sprintf("public_key=%x\nendpoint=127.0.0.1:%d\n", serverKey.PublicKey().Bytes(), cb)) != nil ||
        s.IpcSet(fmt.Sprintf("public_key=%x\nendpoint=127.0.0.1:%d\n", clientKey.PublicKey().Bytes(), sb)) != nil {
        t.Fatal("fixture relay endpoint configuration")
    }
    peer := fmt.Sprintf("%x", clientKey.PublicKey().Bytes())
    if !wireGuardFixtureHandshake(t, s, peer).IsZero() { t.Fatal("unexpected initial handshake") }
    tcp, err := sn.ListenTCPAddrPort(netip.AddrPortFrom(serverIP, 0))
    if err != nil { t.Fatal("fixture TCP listener") }
    defer tcp.Close()
    udp, err := sn.ListenUDPAddrPort(netip.AddrPortFrom(serverIP, 0))
    if err != nil { t.Fatal("fixture UDP listener") }
    defer udp.Close()
    dnsSocket, err := sn.ListenUDPAddrPort(netip.AddrPortFrom(serverIP, 53))
    if err != nil { t.Fatal("fixture DNS listener") }
    defer dnsSocket.Close()
    go func() {
        stream, e := tcp.Accept()
        if e != nil { return }
        defer stream.Close()
        _ = stream.SetDeadline(time.Now().Add(10*time.Second))
        _, _ = io.Copy(stream, stream)
    }()
    go func() {
        b := make([]byte, 1500)
        n, a, e := udp.ReadFrom(b)
        if e == nil { _, _ = udp.WriteTo(b[:n], a) }
    }()
    go func() {
        b := make([]byte, 1500)
        n, a, e := dnsSocket.ReadFrom(b)
        if e != nil { return }
        q := new(dns.Msg)
        if q.Unpack(b[:n]) != nil { return }
        r := new(dns.Msg).SetReply(q)
        r.Answer = append(r.Answer, &dns.A{Hdr: dns.RR_Header{Name:"relay.example.test.", Rrtype:dns.TypeA, Class:dns.ClassINET, Ttl:30}, A:serverIP.AsSlice()})
        wire, e := r.Pack()
        if e == nil { _, _ = dnsSocket.WriteTo(wire, a) }
    }()
    tcpAddr, err := netip.ParseAddrPort(tcp.Addr().String())
    if err != nil { t.Fatal("fixture TCP address") }
    udpAddr, err := netip.ParseAddrPort(udp.LocalAddr().String())
    if err != nil { t.Fatal("fixture UDP address") }
    ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
    defer cancel()
    tcpStarted := time.Now()
    stream, err := cn.DialContextTCPAddrPort(ctx, tcpAddr)
    if err != nil { t.Fatal("relay TCP dial") }
    defer stream.Close()
    _ = stream.SetDeadline(time.Now().Add(10*time.Second))
    msg := bytes.Repeat([]byte{0x39}, 512)
    got := make([]byte, len(msg))
    if _, err := stream.Write(msg); err != nil { t.Fatal("relay TCP write") }
    if _, err := io.ReadFull(stream, got); err != nil || !bytes.Equal(msg, got) { t.Fatal("relay TCP payload") }
    tcpElapsed := time.Since(tcpStarted)
    _ = stream.Close()
    udpStarted := time.Now()
    u, err := cn.DialUDPAddrPort(netip.AddrPort{}, udpAddr)
    if err != nil { t.Fatal("relay UDP dial") }
    defer u.Close()
    _ = u.SetDeadline(time.Now().Add(5*time.Second))
    if _, err := u.Write(msg); err != nil { t.Fatal("relay UDP write") }
    if n, err := u.Read(got); err != nil || n != len(msg) || !bytes.Equal(msg, got) { t.Fatal("relay UDP payload") }
    udpElapsed := time.Since(udpStarted)
    dnsStarted := time.Now()
    d, err := cn.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(serverIP, 53))
    if err != nil { t.Fatal("relay DNS dial") }
    defer d.Close()
    _ = d.SetDeadline(time.Now().Add(5*time.Second))
    query := new(dns.Msg).SetQuestion("relay.example.test.", dns.TypeA)
    request, err := query.Pack()
    if err != nil { t.Fatal("fixture DNS request") }
    if _, err := d.Write(request); err != nil { t.Fatal("relay DNS write") }
    buf := make([]byte, 1500)
    n, err := d.Read(buf)
    reply := new(dns.Msg)
    if err != nil || reply.Unpack(buf[:n]) != nil || reply.Id != query.Id || !reply.Response ||
        len(reply.Answer) != 1 { t.Fatal("relay DNS payload") }
    a, ok := reply.Answer[0].(*dns.A)
    if !ok || !bytes.Equal(a.A.To4(), serverIP.AsSlice()) { t.Fatal("relay DNS answer") }
    if wireGuardFixtureHandshake(t, s, peer).IsZero() { t.Fatal("no authenticated WireGuard handshake") }
    fmt.Printf("RELAY_METRICS tcp_connect_echo_ms=%d udp_echo_ms=%d dns_ms=%d\n", tcpElapsed.Milliseconds(), udpElapsed.Milliseconds(), time.Since(dnsStarted).Milliseconds())
    fmt.Println("PAYLOAD_OK")
    // Keep the UDP endpoints alive until the JVM stops pumping datagrams.
    // The parent and go test both enforce independent deadlines.
    var ack string
    if _, err := fmt.Fscan(os.Stdin, &ack); err != nil || ack != "STOP" {
        t.Fatal("missing relay stop acknowledgement")
    }
}
