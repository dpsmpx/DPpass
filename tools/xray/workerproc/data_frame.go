package workerproc

import (
	"encoding/binary"
	"io"
	"net/netip"
)

// D-143: codec for a future dedicated data channel, not the control pipe.
// One reader and one serialized writer per channel are required.
type FrameKind byte

const (
	OpenTCP FrameKind = iota + 1
	OpenUDP
	Opened
	Failed
	TCPData
	UDPData
	FinishTCP
	CloseFlow
)

const (
	MaxTCPData = 32 * 1024
	MaxUDPData = 65507
)

type Frame struct {
	Kind FrameKind
	Flow uint32
	Data []byte
}

func validFrameSize(kind FrameKind, size uint32) bool {
	switch kind {
	case OpenTCP, OpenUDP:
		return size == 6 || size == 18
	case Opened, Failed, FinishTCP, CloseFlow:
		return size == 0
	case TCPData:
		return size > 0 && size <= MaxTCPData
	case UDPData:
		return size <= MaxUDPData
	default:
		return false
	}
}

// Endpoint rejects ambiguous mapped addresses, scopes and unusable endpoints.
// Domain-name handling is deliberately outside this initial wire contract.
func (f Frame) Endpoint() (netip.AddrPort, error) {
	if (f.Kind != OpenTCP && f.Kind != OpenUDP) || !validFrameSize(f.Kind, uint32(len(f.Data))) || f.Flow == 0 {
		return netip.AddrPort{}, ErrProtocol
	}
	addr, ok := netip.AddrFromSlice(f.Data[:len(f.Data)-2])
	port := binary.BigEndian.Uint16(f.Data[len(f.Data)-2:])
	if !ok || addr.Is4In6() || addr.IsUnspecified() || addr.IsMulticast() || port == 0 {
		return netip.AddrPort{}, ErrProtocol
	}
	return netip.AddrPortFrom(addr, port), nil
}

func validFrame(f Frame) bool {
	if f.Flow == 0 || len(f.Data) > MaxUDPData || !validFrameSize(f.Kind, uint32(len(f.Data))) {
		return false
	}
	if f.Kind == OpenTCP || f.Kind == OpenUDP {
		_, err := f.Endpoint()
		return err == nil
	}
	return true
}

// WriteFrame rejects invalid frames before writing any bytes. A write error
// invalidates the channel: callers must not retry a partially written frame.
func WriteFrame(w io.Writer, f Frame) error {
	if !validFrame(f) {
		return ErrProtocol
	}
	var header [9]byte
	header[0] = byte(f.Kind)
	binary.BigEndian.PutUint32(header[1:5], f.Flow)
	binary.BigEndian.PutUint32(header[5:], uint32(len(f.Data)))
	for _, part := range [][]byte{header[:], f.Data} {
		if len(part) == 0 {
			continue
		}
		if n, err := w.Write(part); err != nil || n != len(part) {
			return ErrProtocol
		}
	}
	return nil
}

// ReadFrame bounds allocation using the header, then validates the body.
// On any error the channel must be closed; no resynchronization is attempted.
func ReadFrame(r io.Reader) (Frame, error) {
	var header [9]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return Frame{}, ErrProtocol
	}
	kind := FrameKind(header[0])
	flow := binary.BigEndian.Uint32(header[1:5])
	size := binary.BigEndian.Uint32(header[5:])
	if flow == 0 || !validFrameSize(kind, size) {
		return Frame{}, ErrProtocol
	}
	f := Frame{Kind: kind, Flow: flow, Data: make([]byte, int(size))}
	if _, err := io.ReadFull(r, f.Data); err != nil || !validFrame(f) {
		clear(f.Data)
		return Frame{}, ErrProtocol
	}
	return f, nil
}

// OpenFrame creates a canonical parent request for a numeric destination.
// Flow IDs are allocated by the owner of the channel generation.
func OpenFrame(kind FrameKind, id uint32, endpoint netip.AddrPort) (Frame, error) {
	if (kind != OpenTCP && kind != OpenUDP) || id == 0 || !endpoint.IsValid() ||
		endpoint.Addr().Zone() != "" || endpoint.Addr().Is4In6() {
		return Frame{}, ErrProtocol
	}
	data := endpoint.Addr().AsSlice()
	data = binary.BigEndian.AppendUint16(data, endpoint.Port())
	f := Frame{Kind: kind, Flow: id, Data: data}
	if !validFrame(f) {
		return Frame{}, ErrProtocol
	}
	return f, nil
}
