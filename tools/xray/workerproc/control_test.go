package workerproc

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestSnapshotProtocolIsOptInAndBounded(t *testing.T) {
	var request bytes.Buffer
	if err:=writeMessage(&request,configure,[]byte("synthetic"));err!=nil{t.Fatal(err)}
	if err:=writeMessage(&request,snapshotRequest,nil);err!=nil{t.Fatal(err)}
	raw:=append([]byte(nil),request.Bytes()...)
	start:=func([]byte)(io.Closer,error){return io.NopCloser(bytes.NewReader(nil)),nil}
	var out bytes.Buffer
	if err:=ServeConfigured(bytes.NewReader(raw),&out,start);err==nil{t.Fatal("legacy worker accepted snapshot")}
	out.Reset()
	want:=[]byte{1,1,2}
	if err:=ServeConfiguredWithSnapshot(bytes.NewReader(raw),&out,start,func()([]byte,error){return want,nil});err!=nil{t.Fatal(err)}
	if string(out.Next(len(Hello)))!=Hello{t.Fatal("hello")}
	if kind,_,err:=readMessage(&out);err!=nil || kind!=accepted{t.Fatal("ack")}
	if kind,data,err:=readMessage(&out);err!=nil || kind!=snapshotResponse || !bytes.Equal(data,want){t.Fatal("snapshot")}
	if err:=writeMessage(&out,snapshotResponse,make([]byte,275));err==nil{t.Fatal("oversized snapshot accepted")}
}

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
