//go:build linux

package bridge

import (
    "context"
    "errors"
    "net"
    "net/netip"

    xnet "github.com/xtls/xray-core/common/net"
    "github.com/xtls/xray-core/transport/internet"
)

// PersonalRelayProtector is an explicit native owner contract, not a
// configuration field or a subscription setting. The owner selects one
// loopback relay port and accepts exactly one bound source socket per
// generation. Callbacks must be nonblocking and must not reenter bridge.
type PersonalRelayProtector interface {
    Protector
    RelayPort() uint16
    RelaySocketBound(sourcePort uint16) bool
}

var errPersonalRelaySocket = errors.New("personal VPN relay socket refused")

// At most one admitted UDP socket per guard generation. Access only
// under guardMu; the raw UDPConn has no callback into the guard.
var relaySocket *net.UDPConn

func relayGuardSnapshot() (PersonalRelayProtector, uint64) {
    guardMu.RLock()
    defer guardMu.RUnlock()
    p, _ := guard.(PersonalRelayProtector)
    return p, guardEpoch
}

func relayEpochCurrent(epoch uint64) bool {
    guardMu.RLock()
    defer guardMu.RUnlock()
    return guardEpoch == epoch
}

// The default dialer applies the installed protection hook before bind.
// Its UDP path returns an unconnected PacketConnWrapper. Only after bind
// can the real source port be published to the owner, before WG can send.
func dialPersonalRelay(ctx context.Context, base internet.SystemDialer, dest xnet.Destination, opt *internet.SocketConfig) (bool, net.Conn, error) {
    owner, epoch := relayGuardSnapshot()
    if owner == nil {
        return false, nil, nil
    }
    loop := netip.MustParseAddr("127.0.0.1")
    port := owner.RelayPort()
    if port < 1024 || dest.Network != xnet.Network_UDP || dest.Address == nil ||
        dest.Address.String() != loop.String() || uint16(dest.Port) != port || opt != nil {
        return true, nil, errPersonalRelaySocket
    }
    if ctx.Err() != nil || !relayEpochCurrent(epoch) {
        return true, nil, errPersonalRelaySocket
    }
    c, err := base.Dial(ctx, xnet.IPAddress(net.IPv4(127, 0, 0, 1)), dest, nil)
    if err != nil {
        return true, nil, err
    }
    if c == nil {
        return true, nil, errPersonalRelaySocket
    }
    retained := false
    defer func() { if !retained { _ = c.Close() } }()
    wrapper, ok := c.(*xnet.PacketConnWrapper)
    if !ok {
        return true, nil, errPersonalRelaySocket
    }
    udp, ok := wrapper.PacketConn.(*net.UDPConn)
    if !ok {
        return true, nil, errPersonalRelaySocket
    }
    local, ok := udp.LocalAddr().(*net.UDPAddr)
    if !ok || !local.IP.Equal(net.IPv4(127, 0, 0, 1)) ||
        local.Port < 1024 || local.Port > 65535 || local.Port == int(port) {
        return true, nil, errPersonalRelaySocket
    }
    remote := netip.AddrPortFrom(loop, port)
    if !sameRelayPeer(wrapper.Dest, remote) {
        return true, nil, errPersonalRelaySocket
    }
    guardMu.Lock()
    accepted := guardEpoch == epoch && relaySocket == nil && ctx.Err() == nil &&
        owner.RelaySocketBound(uint16(local.Port)) && ctx.Err() == nil
    if accepted {
        // Register under the same lock as retirement. No replacement
        // socket is admitted, even if the original was closed early.
        relaySocket = udp
        wrapper.PacketConn = &personalRelayPacketConn{PacketConn: udp, peer: remote, epoch: epoch}
        retained = true
    }
    guardMu.Unlock()
    if !accepted {
        return true, nil, errPersonalRelaySocket
    }
    return true, wrapper, nil
}

func sameRelayPeer(addr net.Addr, expected netip.AddrPort) bool {
    udp, ok := addr.(*net.UDPAddr)
    if !ok || udp == nil || udp.Zone != "" {
        return false
    }
    actual := udp.AddrPort()
    return actual.Addr().Unmap() == expected.Addr() && actual.Port() == expected.Port()
}

type personalRelayPacketConn struct {
    net.PacketConn
    peer netip.AddrPort
    epoch uint64
}

func (c *personalRelayPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
    if !relayEpochCurrent(c.epoch) || !sameRelayPeer(addr, c.peer) {
        return 0, net.ErrClosed
    }
    n, err := c.PacketConn.WriteTo(p, net.UDPAddrFromAddrPort(c.peer))
    if err == nil && !relayEpochCurrent(c.epoch) {
        // An already-issued datagram cannot be recalled. Do not report
        // success to a retired owner or retry on a replacement socket.
        return n, net.ErrClosed
    }
    return n, err
}

func (c *personalRelayPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
    for relayEpochCurrent(c.epoch) {
        n, addr, err := c.PacketConn.ReadFrom(p)
        if err != nil { return 0, nil, err }
        if !relayEpochCurrent(c.epoch) { break }
        if sameRelayPeer(addr, c.peer) { return n, addr, nil }
    }
    return 0, nil, net.ErrClosed
}
