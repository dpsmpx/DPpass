//go:build linux

package bridge

import (
    "context"
    "net"
    "errors"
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

func TestPersonalRelayRetiresExactSocket(t *testing.T) {
    if err := installHook(); err != nil { t.Fatal(err) }
    target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127,0,0,1)})
    if err != nil { t.Fatal(err) }
    defer target.Close()
    dest, err := xnet.ParseDestination("udp:" + target.LocalAddr().String())
    if err != nil { t.Fatal(err) }
    defer setGuard(denyAll{})
    for _, action := range []string{"explicit retirement", "guard replacement"} {
        t.Run(action, func(t *testing.T) {
            p := &relayFixtureProtector{port:uint16(dest.Port),allow:true}
            setGuard(p)
            base := &internet.DefaultSystemDialer{}
            ctx := context.Background()
            handled,c,err := dialPersonalRelay(ctx,base,dest,nil)
            if !handled || c == nil || err != nil { t.Fatal("initial dial",err) }
            defer c.Close()
            raw := c.(*xnet.PacketConnWrapper).PacketConn.(*personalRelayPacketConn).PacketConn
            started, done := make(chan struct{}), make(chan error,1)
            go func() {
                close(started)
                _,_,err := raw.ReadFrom(make([]byte,32))
                done <- err
            }()
            <-started
            next := &relayFixtureProtector{port:uint16(dest.Port),allow:true}
            if action == "explicit retirement" {
                retirePersonalRelay()
            } else {
                setGuard(next)
            }
            select {
            case err := <-done:
                if !errors.Is(err,net.ErrClosed) { t.Fatal("read not closed",err) }
            case <-time.After(2*time.Second):
                t.Fatal("retirement left reader blocked")
            }
            if _,err := c.Write([]byte{1}); !errors.Is(err,net.ErrClosed) {
                t.Fatal("old owner wrote after retirement",err)
            }
            if action == "explicit retirement" { setGuard(next) }
            handled,replacement,err := dialPersonalRelay(ctx,base,dest,nil)
            if !handled || replacement == nil || err != nil { t.Fatal("replacement dial",err) }
            defer replacement.Close()
            _ = c.Close()
            if _,err := replacement.Write([]byte{2}); err != nil { t.Fatal("stale close harmed replacement",err) }
            if err := replacement.Close(); err != nil { t.Fatal(err) }
            handled,extra,err := dialPersonalRelay(ctx,base,dest,nil)
            if !handled || extra != nil || err == nil { t.Fatal("same generation admitted a second socket") }
            retirePersonalRelay()
            retirePersonalRelay()
        })
    }
}

type cancellingRelayProtector struct {
    relayFixtureProtector
    cancel context.CancelFunc
}

func (p *cancellingRelayProtector) RelaySocketBound(port uint16) bool {
    p.cancel()
    return p.relayFixtureProtector.RelaySocketBound(port)
}

func TestPersonalRelayCancelsBeforePublication(t *testing.T) {
    if err := installHook(); err != nil { t.Fatal(err) }
    target, err := net.ListenUDP("udp4", &net.UDPAddr{IP:net.IPv4(127,0,0,1)})
    if err != nil { t.Fatal(err) }
    defer target.Close()
    dest, err := xnet.ParseDestination("udp:" + target.LocalAddr().String())
    if err != nil { t.Fatal(err) }
    ctx,cancel := context.WithCancel(context.Background())
    defer cancel()
    owner := &cancellingRelayProtector{relayFixtureProtector:relayFixtureProtector{port:uint16(dest.Port),allow:true},cancel:cancel}
    setGuard(owner)
    defer setGuard(denyAll{})
    handled,c,err := dialPersonalRelay(ctx,&internet.DefaultSystemDialer{},dest,nil)
    if !handled || c != nil || err == nil || owner.source.Load() == 0 { t.Fatal("cancelled callback published socket") }
    guardMu.RLock()
    registered := relaySocket != nil
    guardMu.RUnlock()
    if registered { t.Fatal("cancelled socket retained") }
}

func TestPersonalRelayLateDialAfterReplacement(t *testing.T) {
    if err := installHook(); err != nil { t.Fatal(err) }
    target,err := net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)})
    if err != nil { t.Fatal(err) }
    defer target.Close()
    dest,err := xnet.ParseDestination("udp:" + target.LocalAddr().String())
    if err != nil { t.Fatal(err) }
    owner := &relayFixtureProtector{port:uint16(dest.Port),allow:true}
    next := &relayFixtureProtector{port:uint16(dest.Port),allow:true}
    setGuard(owner)
    defer setGuard(denyAll{})
    var late net.Conn
    dialer := generationTestDialer{dial:func()(net.Conn,error) {
        c,err := (&internet.DefaultSystemDialer{}).Dial(context.Background(),xnet.IPAddress(net.IPv4(127,0,0,1)),dest,nil)
        late = c
        setGuard(next)
        return c,err
    }}
    handled,c,err := dialPersonalRelay(context.Background(),dialer,dest,nil)
    if !handled || c != nil || err == nil || late == nil { t.Fatal("late dial not rejected",err) }
    if owner.source.Load() != 0 || next.source.Load() != 0 { t.Fatal("late dial published source") }
    if _,err := late.Write([]byte{1}); !errors.Is(err,net.ErrClosed) { t.Fatal("late socket not closed",err) }
}
