//go:build linux

package bridge

import (
    "context"
    "net"
    "sync/atomic"
    "testing"
    "time"

    xnet "github.com/xtls/xray-core/common/net"
    "github.com/xtls/xray-core/transport/internet"
)

type relayFixtureProtector struct {
    port uint16
    allow bool
    source atomic.Uint32
}

func (p *relayFixtureProtector) Protect(int) bool { return p.allow }
func (p *relayFixtureProtector) RelayPort() uint16 { return p.port }
func (p *relayFixtureProtector) RelaySocketBound(port uint16) bool {
    return p.source.CompareAndSwap(0, uint32(port))
}

func TestPersonalRelaySocketBoundBeforeUseAndFixedPeer(t *testing.T) {
    if err := installHook(); err != nil { t.Fatal(err) }
    target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127,0,0,1)})
    if err != nil { t.Fatal(err) }
    defer target.Close()
    stranger, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127,0,0,1)})
    if err != nil { t.Fatal(err) }
    defer stranger.Close()
    dest, err := xnet.ParseDestination("udp:" + target.LocalAddr().String())
    if err != nil { t.Fatal(err) }
    p := &relayFixtureProtector{port:uint16(dest.Port),allow:true}
    setGuard(p)
    defer setGuard(denyAll{})
    base := &internet.DefaultSystemDialer{}
    ctx := context.Background()
    handled, c, err := dialPersonalRelay(ctx, base, dest, nil)
    if !handled || err != nil || c == nil { t.Fatal("relay socket was not admitted",err) }
    defer c.Close()
    source := c.LocalAddr().(*net.UDPAddr)
    if p.source.Load() != uint32(source.Port) || !source.IP.Equal(net.IPv4(127,0,0,1)) {
        t.Fatal("bound source was not published before use")
    }
    wrapper := c.(*xnet.PacketConnWrapper)
    if _, err := wrapper.PacketConn.WriteTo([]byte{1}, stranger.LocalAddr()); err == nil {
        t.Fatal("alternate destination accepted")
    }
    _ = target.SetReadDeadline(time.Now().Add(2*time.Second))
    if _, err := c.Write([]byte{2}); err != nil { t.Fatal(err) }
    buf := make([]byte,32)
    n, from, err := target.ReadFromUDP(buf)
    if err != nil || n != 1 || buf[0] != 2 || from.Port != source.Port { t.Fatal("fixed peer send failed") }
    if _, err := stranger.WriteToUDP([]byte{3}, source); err != nil { t.Fatal(err) }
    if _, err := target.WriteToUDP([]byte{4}, source); err != nil { t.Fatal(err) }
    _ = c.SetReadDeadline(time.Now().Add(2*time.Second))
    if n, err := c.Read(buf); err != nil || n != 1 || buf[0] != 4 { t.Fatal("fixed peer receive failed") }
    wrong, err := xnet.ParseDestination("udp:" + stranger.LocalAddr().String())
    if err != nil { t.Fatal(err) }
    if handled, extra, err := dialPersonalRelay(ctx,base,wrong,nil); !handled || extra != nil || err == nil {
        t.Fatal("unexpected destination was not refused")
    }
    if handled, extra, err := dialPersonalRelay(ctx,base,dest,nil); !handled || extra != nil || err == nil {
        t.Fatal("second source socket was not refused")
    }
    setGuard(denyAll{})
    if _, err := c.Write([]byte{5}); err == nil { t.Fatal("retired generation sent a packet") }
}

func TestPersonalRelaySocketProtectionRefusalDoesNotPublishPort(t *testing.T) {
    if err := installHook(); err != nil { t.Fatal(err) }
    p := &relayFixtureProtector{port:43123,allow:false}
    setGuard(p)
    defer setGuard(denyAll{})
    dest, err := xnet.ParseDestination("udp:127.0.0.1:43123")
    if err != nil { t.Fatal(err) }
    handled,c,err := dialPersonalRelay(context.Background(),&internet.DefaultSystemDialer{},dest,nil)
    if !handled || c != nil || err == nil || p.source.Load() != 0 { t.Fatal("refused socket was published") }
}
