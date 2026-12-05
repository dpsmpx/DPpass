package workerproc

import (
	"bytes"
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
	snapshotRequest messageKind = 4
	snapshotResponse messageKind = 5
)

var ErrProtocol = errors.New("worker: invalid control message")

func validMessage(kind messageKind, size uint32) bool {
	switch kind {
	case configure:
		return size > 0 && size <= maxConfigBytes
	case accepted, rejected, snapshotRequest:
		return size == 0
	case snapshotResponse:
		return size >= 2 && size <= 274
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

// ServeConfigured is the worker side of D-139. The adapter receives only a
// bounded application-owned config and acknowledges after its core starts.
// Until a data protocol is negotiated, any bytes after CONFIG are rejected.
func ServeConfigured(in io.Reader, out io.Writer, start func([]byte) (io.Closer, error)) error {
	return serveConfigured(in, out, start, func() error { return expectControlEOF(in) })
}

// ServeConfiguredWithSnapshot is opt-in. Existing workers still accept
// only EOF after config. The snapshot callback is read-only and bounded.
func ServeConfiguredWithSnapshot(in io.Reader,out io.Writer,start func([]byte)(io.Closer,error),snapshot func()([]byte,error))error {
	if snapshot==nil{return ErrConfig}
	return serveConfigured(in,out,start,func()error{
		for {
			var first [1]byte
			n,err:=in.Read(first[:])
			if n==0 && err==io.EOF{return nil}
			if err!=nil || n!=1{return ErrProtocol}
			kind,data,err:=readMessage(io.MultiReader(bytes.NewReader(first[:]),in))
			clear(data)
			if err!=nil || kind!=snapshotRequest{return ErrProtocol}
			payload,err:=snapshot()
			if err!=nil{return ErrProtocol}
			if err:=writeMessage(out,snapshotResponse,payload);err!=nil{return err}
		}
	})
}

func serveConfigured(in io.Reader, out io.Writer, start func([]byte) (io.Closer, error), wait func() error) error {
	if start == nil || wait == nil {
		return ErrConfig
	}
	if n, err := io.WriteString(out, Hello); err != nil || n != len(Hello) {
		return ErrProtocol
	}
	kind, data, err := readMessage(in)
	if err != nil || kind != configure {
		clear(data)
		return ErrProtocol
	}
	instance, err := start(data)
	clear(data)
	if err != nil || instance == nil {
		if instance != nil {
			_ = instance.Close()
		}
		_ = writeMessage(out, rejected, nil)
		return ErrConfig
	}
	defer instance.Close()
	if err := writeMessage(out, accepted, nil); err != nil {
		return err
	}
	return wait()
}

func expectControlEOF(in io.Reader) error {
	var extra [1]byte
	n, err := in.Read(extra[:])
	if n != 0 || err != io.EOF {
		return ErrProtocol
	}
	return nil
}
