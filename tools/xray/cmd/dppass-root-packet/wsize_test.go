//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"
)

func TestWindowCommandWritesPlannedPacket(t *testing.T) {
	raw, _ := hex.DecodeString("4500002c0000400040064e95c0000201c633640201bbc00000000007000000096012faf0f2d0000001030307")
	want := "4500002c0000400040064e95c0000201c633640201bbc000000000070000000960121000ddc6000001030302"
	var out bytes.Buffer
	err := run(context.Background(), []string{"plan-wsize", "4096", "2"}, 1000, bytes.NewReader(raw), &out)
	if err != nil || hex.EncodeToString(out.Bytes()) != want {
		t.Fatalf("offline rewrite: %x, %v", out.Bytes(), err)
	}
}

func TestWindowCommandIsOfflineAndBounded(t *testing.T) {
	for _, example := range []struct {
		args []string
		data []byte
		ok   bool
	}{
		{[]string{"plan-wsize", "1024", "2"}, []byte{0x60}, true},
		{[]string{"plan-wsize", "-", "0"}, []byte{0x45}, true},
		{[]string{"plan-wsize", "0", "-"}, make([]byte, 100), true},
		{[]string{"plan-wsize", "0", "-"}, make([]byte, 101), false},
		{[]string{"plan-wsize", "0", "-"}, nil, false},
		{[]string{"plan-wsize", "-", "-"}, []byte{0x45}, false},
		{[]string{"plan-wsize", "65536", "-"}, []byte{0x45}, false},
		{[]string{"plan-wsize", "09", "-"}, []byte{0x45}, false},
		{[]string{"plan-wsize", "-", "15"}, []byte{0x45}, false},
		{[]string{"plan-wsize", "1024"}, []byte{0x45}, false},
	} {
		var out bytes.Buffer
		err := run(context.Background(), example.args, 1000, bytes.NewReader(example.data), &out)
		if example.ok {
			if err != nil || !bytes.Equal(example.data, out.Bytes()) {
				t.Fatalf("offline passthrough failed: args %v, error %v", example.args, err)
			}
		} else if err == nil || out.Len() != 0 {
			t.Fatalf("invalid offline input accepted: %v, length %d", example.args, len(example.data))
		}
	}
}
