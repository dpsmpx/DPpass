package workerproc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"testing"
)

type fragmentedReader struct{ io.Reader }

func (r fragmentedReader) Read(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return r.Reader.Read(p)
}

type shortFrameWriter struct{}

func (shortFrameWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestDataFrameRoundTrip(t *testing.T) {
	v4 := []byte{192, 0, 2, 1, 0, 53}
	v6 := append(netip.MustParseAddr("2001:db8::1").AsSlice(), 1, 187)
	frames := []Frame{
		{OpenTCP, 1, v4}, {OpenUDP, 2, v6}, {Opened, 1, nil},
		{Failed, 3, nil}, {TCPData, 1, make([]byte, MaxTCPData)},
		{UDPData, 2, nil}, {UDPData, 2, make([]byte, MaxUDPData)},
		{FinishTCP, 1, nil}, {CloseFlow, 2, nil},
	}
	var b bytes.Buffer
	for _, f := range frames {
		if err := WriteFrame(&b, f); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range frames {
		got, err := ReadFrame(fragmentedReader{&b})
		if err != nil || got.Kind != want.Kind || got.Flow != want.Flow || !bytes.Equal(got.Data, want.Data) {
			t.Fatal("data frame did not round-trip", err)
		}
	}
	if b.Len() != 0 {
		t.Fatal("trailing bytes")
	}
	if got, err := frames[1].Endpoint(); err != nil || got.String() != "[2001:db8::1]:443" {
		t.Fatal("invalid IPv6 endpoint", err)
	}
}

func TestDataFrameRejectsInvalidWrites(t *testing.T) {
	mapped := append(netip.MustParseAddr("::ffff:192.0.2.1").AsSlice(), 0, 53)
	for _, f := range []Frame{
		{99, 1, nil}, {Opened, 0, nil}, {Opened, 1, []byte{1}},
		{TCPData, 1, nil}, {TCPData, 1, make([]byte, MaxTCPData+1)},
		{UDPData, 1, make([]byte, MaxUDPData+1)},
		{OpenTCP, 1, []byte{192, 0, 2, 1, 0, 0}},
		{OpenUDP, 1, []byte{0, 0, 0, 0, 0, 53}},
		{OpenUDP, 1, []byte{224, 0, 0, 1, 0, 53}},
		{OpenTCP, 1, mapped}, {OpenTCP, 1, []byte{1}},
	} {
		var b bytes.Buffer
		if err := WriteFrame(&b, f); !errors.Is(err, ErrProtocol) || b.Len() != 0 {
			t.Fatal("invalid frame written")
		}
	}
	if err := WriteFrame(shortFrameWriter{}, Frame{Opened, 1, nil}); !errors.Is(err, ErrProtocol) {
		t.Fatal("short write accepted")
	}
}

func TestDataFrameRejectsInvalidReads(t *testing.T) {
	for _, raw := range [][]byte{
		nil, {1, 0}, {99, 0, 0, 0, 1, 0, 0, 0, 0},
		{3, 0, 0, 0, 0, 0, 0, 0, 0},
		{5, 0, 0, 0, 1, 255, 255, 255, 255},
		{5, 0, 0, 0, 1, 0, 0, 0, 2, 'x'},
		{1, 0, 0, 0, 1, 0, 0, 0, 6, 192, 0, 2, 1, 0, 0},
	} {
		got, err := ReadFrame(bytes.NewReader(raw))
		if !errors.Is(err, ErrProtocol) || got.Flow != 0 || got.Data != nil {
			t.Fatal("invalid frame accepted")
		}
	}
}

func FuzzDataFrame(f *testing.F) {
	f.Add([]byte{3, 0, 0, 0, 1, 0, 0, 0, 0})
	f.Add([]byte{5, 0, 0, 0, 1, 255, 255, 255, 255})
	f.Fuzz(func(t *testing.T, data []byte) {
		frame, err := ReadFrame(bytes.NewReader(data))
		if err != nil {
			return
		}
		var b bytes.Buffer
		if err := WriteFrame(&b, frame); err != nil {
			t.Fatal(err)
		}
		if b.Len() < 9 || binary.BigEndian.Uint32(b.Bytes()[5:9]) != uint32(len(frame.Data)) || !bytes.Equal(b.Bytes(), data[:b.Len()]) {
			t.Fatal("non-canonical frame")
		}
	})
}

func TestOpenFrameEndpoint(t *testing.T) {
	for _, raw := range []string{"192.0.2.1:53", "[2001:db8::1]:443"} {
		endpoint := netip.MustParseAddrPort(raw)
		for _, kind := range []FrameKind{OpenTCP, OpenUDP} {
			frame, err := OpenFrame(kind, 17, endpoint)
			if err != nil { t.Fatal(err) }
			got, err := frame.Endpoint()
			if err != nil || got != endpoint || frame.Flow != 17 || frame.Kind != kind {
				t.Fatal("endpoint did not round-trip", err)
			}
		}
	}
	for _, raw := range []string{"0.0.0.0:53", "224.0.0.1:53", "[::ffff:192.0.2.1]:53", "[fe80::1%eth0]:53", "192.0.2.1:0"} {
		if _, err := OpenFrame(OpenTCP, 1, netip.MustParseAddrPort(raw)); !errors.Is(err, ErrProtocol) {
			t.Fatal("invalid endpoint accepted")
		}
	}
	if _, err := OpenFrame(OpenTCP, 0, netip.MustParseAddrPort("192.0.2.1:53")); !errors.Is(err, ErrProtocol) {
		t.Fatal("zero ID accepted")
	}
	if _, err := OpenFrame(TCPData, 1, netip.MustParseAddrPort("192.0.2.1:53")); !errors.Is(err, ErrProtocol) {
		t.Fatal("invalid kind accepted")
	}
}
