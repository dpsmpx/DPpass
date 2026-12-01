//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Linux netfilter option for retrieving the destination before NAT.
const originalDestinationOption = 80

func originalDestination(conn *net.TCPConn) (netip.AddrPort, error) {
	family, level := unix.AF_INET, unix.SOL_IP
	if conn.LocalAddr().(*net.TCPAddr).IP.To4() == nil {
		family, level = unix.AF_INET6, unix.SOL_IPV6
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	var address [unix.SizeofSockaddrInet6]byte
	// The IPv4 implementation can leave optlen unchanged on success.
	size := uint32(unix.SizeofSockaddrInet4)
	if family == unix.AF_INET6 {
		size = unix.SizeofSockaddrInet6
	}
	var result unix.Errno
	if err := raw.Control(func(fd uintptr) {
		_, _, result = unix.Syscall6(unix.SYS_GETSOCKOPT, fd, uintptr(level), originalDestinationOption,
			uintptr(unsafe.Pointer(&address[0])), uintptr(unsafe.Pointer(&size)), 0)
	}); err != nil {
		return netip.AddrPort{}, err
	}
	if result != 0 {
		return netip.AddrPort{}, result
	}
	if size > uint32(len(address)) {
		return netip.AddrPort{}, errors.New("oversized original destination")
	}
	return decodeDestination(address[:size], family)
}

func decodeDestination(raw []byte, family int) (netip.AddrPort, error) {
	var address netip.Addr
	switch {
	case family == unix.AF_INET && len(raw) == unix.SizeofSockaddrInet4:
		address = netip.AddrFrom4([4]byte(raw[4:8]))
	case family == unix.AF_INET6 && len(raw) == unix.SizeofSockaddrInet6:
		if binary.NativeEndian.Uint32(raw[24:28]) != 0 {
			return netip.AddrPort{}, errors.New("scoped original destination")
		}
		address = netip.AddrFrom16([16]byte(raw[8:24]))
	default:
		return netip.AddrPort{}, errors.New("unexpected original destination size")
	}
	if int(binary.NativeEndian.Uint16(raw[:2])) != family {
		return netip.AddrPort{}, errors.New("unexpected original destination family")
	}
	return netip.AddrPortFrom(address, binary.BigEndian.Uint16(raw[2:4])), nil
}

func allowedDestination(address netip.AddrPort) bool {
	ip := address.Addr()
	// Direct connections to the listener and traffic needing a zone are
	// never routed. Port scope matches the existing ROOT socket adapter.
	return (address.Port() == 80 || address.Port() == 443) &&
		ip.IsGlobalUnicast() && !ip.Is4In6() && ip.Zone() == ""
}
