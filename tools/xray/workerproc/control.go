package workerproc

import (
	"encoding/binary"
	"errors"
	"io"
)

// D-138: private inherited pipes only. A fixed header bounds allocations
// before reading untrusted worker output. No error contains payload bytes.
const maxConfigBytes = 256 * 1024

type messageKind byte

const (
	configure messageKind = 1
	accepted  messageKind = 2
	rejected  messageKind = 3
)

var ErrProtocol = errors.New("worker: invalid control message")

func validMessage(kind messageKind, size uint32) bool {
	switch kind {
	case configure:
		return size > 0 && size <= maxConfigBytes
	case accepted, rejected:
		return size == 0
	default:
		return false
	}
}

// Header: kind (1 byte), payload size (4 bytes, big endian).
// The protocol version is negotiated by the supervisor hello.
func writeMessage(w io.Writer, kind messageKind, payload []byte) error {
	if len(payload) > maxConfigBytes || !validMessage(kind, uint32(len(payload))) {
		return ErrProtocol
	}
	var header [5]byte
	header[0] = byte(kind)
	binary.BigEndian.PutUint32(header[1:], uint32(len(payload)))
	for _, data := range [][]byte{header[:], payload} {
		if len(data) == 0 {
			continue
		}
		n, err := w.Write(data)
		if err != nil || n != len(data) {
			return ErrProtocol
		}
	}
	return nil
}

func readMessage(r io.Reader) (messageKind, []byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, ErrProtocol
	}
	kind := messageKind(header[0])
	size := binary.BigEndian.Uint32(header[1:])
	if !validMessage(kind, size) {
		return 0, nil, ErrProtocol
	}
	payload := make([]byte, int(size))
	if _, err := io.ReadFull(r, payload); err != nil {
		clear(payload)
		return 0, nil, ErrProtocol
	}
	return kind, payload, nil
}
