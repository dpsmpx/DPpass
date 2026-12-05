package workerproc

import (
	"bytes"
	"errors"
	"testing"
)

func TestControlMessageRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		kind messageKind
		body []byte
	}{
		{configure, []byte("synthetic config")},
		{configure, make([]byte, maxConfigBytes)},
		{accepted, nil},
		{rejected, nil},
	} {
		var b bytes.Buffer
		if err := writeMessage(&b, tc.kind, tc.body); err != nil {
			t.Fatal(err)
		}
		kind, data, err := readMessage(&b)
		if err != nil || kind != tc.kind || !bytes.Equal(data, tc.body) || b.Len() != 0 {
			t.Fatal("control message did not round-trip")
		}
	}
}

func TestControlMessageRejectsMalformedHeaderAndTruncatedBody(t *testing.T) {
	for _, raw := range [][]byte{
		nil, {1, 0}, {99, 0, 0, 0, 0},
		{1, 0, 0, 0, 0}, {1, 0xff, 0xff, 0xff, 0xff},
		{2, 0, 0, 0, 1}, {3, 0, 0, 0, 1},
		{1, 0, 0, 0, 2, 'x'},
	} {
		if _, _, err := readMessage(bytes.NewReader(raw)); !errors.Is(err, ErrProtocol) {
			t.Fatalf("malformed control message accepted: %v", err)
		}
	}
}

func TestControlMessageRejectsInvalidWrites(t *testing.T) {
	for _, tc := range []struct {
		kind messageKind
		body []byte
	}{
		{99, nil}, {configure, nil}, {configure, make([]byte, maxConfigBytes+1)},
		{accepted, []byte("x")}, {rejected, []byte("x")},
	} {
		var b bytes.Buffer
		if err := writeMessage(&b, tc.kind, tc.body); !errors.Is(err, ErrProtocol) || b.Len() != 0 {
			t.Fatal("invalid control message written")
		}
	}
}
