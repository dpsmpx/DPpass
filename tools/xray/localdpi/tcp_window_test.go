package localdpi

import (
	"bytes"
	"encoding/binary"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestTCPWindowPlanMatchesPinnedZapret2(t *testing.T) {
	raw, err := os.ReadFile("testdata/zapret2-wsize.tsv")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		values := strings.Split(strings.TrimSuffix(line, "\r"), "\t")
		if len(values) != 9 {
			t.Fatalf("bad oracle row: %q", line)
		}
		numeric := func(index int) *uint16 {
			t.Helper()
			if values[index] == "-" {
				return nil
			}
			value, err := strconv.ParseUint(values[index], 10, 16)
			if err != nil {
				t.Fatalf("invalid oracle value in row %q: %v", line, err)
			}
			return new(uint16(value))
		}
		for _, ipv6 := range []bool{false, true} {
			family := "/IPv4"
			if ipv6 {
				family = "/IPv6"
			}
			t.Run(values[0]+family, func(t *testing.T) {
				var tcpOptions []byte
				oldScale := numeric(3)
				if oldScale != nil {
					tcpOptions = []byte{1, 3, 3, byte(*oldScale)}
				}
				options := TCPWindowOptions{Window: numeric(4)}
				if scale := numeric(5); scale != nil {
					options.Scale = new(uint8(*scale))
				}
				ip, start := windowFixture(ipv6, byte(*numeric(1)), *numeric(2), tcpOptions)
				before := bytes.Clone(ip)
				got, err := PlanTCPWindow(ip, options)
				if err != nil || (got != nil) != (values[6] == "1") {
					t.Fatalf("verdict matches original: got %x, %v, oracle %q", got, err, line)
				}
				if got != nil {
					expected := bytes.Clone(before)
					binary.BigEndian.PutUint16(expected[start+14:], *numeric(7))
					if resultScale := numeric(8); resultScale != nil {
						expected[start+23] = byte(*resultScale)
					}
					fixWindowFixtureChecksum(expected, start)
					if !bytes.Equal(got, expected) || referenceWindowChecksum(got, start) != 0 {
						t.Fatalf("replacement or checksum mismatch\n got: %x\nwant: %x", got, expected)
					}
				}
				if !bytes.Equal(before, ip) {
					t.Fatal("planner mutated the original")
				}
			})
		}
	}
}

func TestTCPWindowPlanLeavesUnsupportedPacketsUntouched(t *testing.T) {
	options := TCPWindowOptions{Window: new(uint16(4096))}
	checkPass := func(name string, raw []byte) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			before := bytes.Clone(raw)
			got, err := PlanTCPWindow(raw, options)
			if err != nil || got != nil || !bytes.Equal(raw, before) {
				t.Fatalf("ineligible packet changed: %x, %v", got, err)
			}
		})
	}
	for _, oc := range []struct {
		name string
		opts []byte
	}{
		{"TCP MD5", append([]byte{19, 18}, make([]byte, 18)...)},
		{"TCP AO", append([]byte{29, 16, 1, 2}, make([]byte, 12)...)},
		{"unknown option", []byte{253, 4, 1, 2}},
		{"bad length", []byte{3, 1, 4, 0}},
		{"truncated length", []byte{1, 1, 1, 3}},
		{"duplicate scale", []byte{3, 3, 7, 3, 3, 4, 0, 0}},
		{"out of range scale", []byte{3, 3, 15, 0}},
		{"nonzero EOL padding", []byte{0, 0, 0, 1}},
	} {
		packet, _ := windowFixture(false, 0x12, 64240, oc.opts)
		checkPass(oc.name, packet)
	}
	for _, tc := range []struct {
		name  string
		ipv6  bool
		alter func([]byte, int)
	}{
		{"IPv4 options", false, func(raw []byte, _ int) { raw[0] = 0x46 }},
		{"IPv4 first fragment", false, func(raw []byte, _ int) { raw[6] = 0x20 }},
		{"IPv4 later fragment", false, func(raw []byte, _ int) { raw[7] = 1 }},
		{"IPv4 bad total length", false, func(raw []byte, _ int) { raw[3]-- }},
		{"IPv4 bad header checksum", false, func(raw []byte, _ int) { raw[10] ^= 1 }},
		{"IPv6 extension header", true, func(raw []byte, _ int) { raw[6] = 44 }},
		{"IPv6 bad payload length", true, func(raw []byte, _ int) { raw[5]-- }},
		{"UDP", true, func(raw []byte, _ int) { raw[6] = 17 }},
		{"TCP payload", true, func(raw []byte, start int) { raw[start+12] = 5 << 4; fixWindowFixtureChecksum(raw, start) }},
		{"TCP reset", true, func(raw []byte, start int) { raw[start+13] |= 4; fixWindowFixtureChecksum(raw, start) }},
		{"TCP bad checksum", true, func(raw []byte, start int) { raw[start+16] ^= 1 }},
	} {
		packet, start := windowFixture(tc.ipv6, 0x12, 64240, []byte{1, 3, 3, 7})
		tc.alter(packet, start)
		// Recompute legitimate IPv4 headers so option/fragment rejection
		// does not succeed merely because their checksums were invalid.
		if !tc.ipv6 && tc.name != "IPv4 bad header checksum" {
			binary.BigEndian.PutUint16(packet[10:], 0)
			binary.BigEndian.PutUint16(packet[10:], referenceChecksum(packet[:20]))
		}
		checkPass(tc.name, packet)
	}
	for _, invalid := range []TCPWindowOptions{{}, {Scale: new(uint8(15))}} {
		if got, err := PlanTCPWindow(nil, invalid); err == nil || got != nil {
			t.Fatalf("invalid argument accepted: %+v", invalid)
		}
	}
}

func TestTCPWindowPlanPreservesOtherOptions(t *testing.T) {
	tcpOptions := []byte{2, 4, 5, 180, 4, 2, 1, 3, 3, 7, 8, 10, 0, 1, 2, 3, 0, 0, 0, 0}
	ip, start := windowFixture(true, 0x12, 64240, tcpOptions)
	out, err := PlanTCPWindow(ip, TCPWindowOptions{Scale: new(uint8(2))})
	if err != nil || out == nil {
		t.Fatalf("common options were rejected: %v", err)
	}
	expected := bytes.Clone(ip)
	expected[start+29] = 2
	fixWindowFixtureChecksum(expected, start)
	if !bytes.Equal(expected, out) {
		t.Fatalf("changed data outside scale and checksum: %x", out)
	}
}

func FuzzPlanTCPWindow(f *testing.F) {
	for _, ipv6 := range []bool{false, true} {
		raw, _ := windowFixture(ipv6, 0x12, 64240, []byte{1, 3, 3, 7})
		f.Add(raw)
	}
	f.Add([]byte{0x60})
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > TCPWindowPacketLimit {
			return
		}
		before := bytes.Clone(raw)
		out, err := PlanTCPWindow(raw, TCPWindowOptions{Window: new(uint16(1024)), Scale: new(uint8(0))})
		if err != nil || !bytes.Equal(before, raw) {
			t.Fatal("plan failed or modified input")
		}
		if out != nil {
			start := 20
			if raw[0]>>4 == 6 {
				start = 40
			}
			if len(out) != len(raw) || !bytes.Equal(raw[:start], out[:start]) || referenceWindowChecksum(out, start) != 0 {
				t.Fatal("rewrite changed IP header, length, or TCP checksum")
			}
		}
	})
}

func windowFixture(ipv6 bool, flags byte, window uint16, options []byte) ([]byte, int) {
	start := 20
	if ipv6 {
		start = 40
	}
	ip := make([]byte, start+20+len(options))
	if ipv6 {
		ip[0], ip[6], ip[7] = 0x60, 6, 64
		binary.BigEndian.PutUint16(ip[4:], uint16(len(ip)-start))
		copy(ip[8:], []byte{0x20, 1, 0x0d, 0xb8, 1})
		copy(ip[24:], []byte{0x20, 1, 0x0d, 0xb8, 2})
	} else {
		ip[0], ip[6], ip[8], ip[9] = 0x45, 0x40, 64, 6
		binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
		copy(ip[12:], []byte{192, 0, 2, 1, 198, 51, 100, 2})
		binary.BigEndian.PutUint16(ip[10:], referenceChecksum(ip[:20]))
	}
	tcp := ip[start:]
	copy(tcp, []byte{0x01, 0xbb, 0xc0, 0x00, 0, 0, 0, 7, 0, 0, 0, 9})
	tcp[12] = byte((len(tcp) / 4) << 4)
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:], window)
	copy(tcp[20:], options)
	fixWindowFixtureChecksum(ip, start)
	return ip, start
}

func fixWindowFixtureChecksum(ip []byte, start int) {
	binary.BigEndian.PutUint16(ip[start+16:], 0)
	binary.BigEndian.PutUint16(ip[start+16:], referenceWindowChecksum(ip, start))
}

// Build the full wire pseudoheader independently of the planner.
func referenceWindowChecksum(ip []byte, start int) uint16 {
	var pseudo []byte
	if start == 20 {
		pseudo = append(bytes.Clone(ip[12:20]), 0, 6)
		pseudo = binary.BigEndian.AppendUint16(pseudo, uint16(len(ip)-start))
	} else {
		pseudo = binary.BigEndian.AppendUint32(bytes.Clone(ip[8:40]), uint32(len(ip)-start))
		pseudo = append(pseudo, 0, 0, 0, 6)
	}
	return referenceChecksum(append(pseudo, ip[start:]...))
}

func referenceChecksum(raw []byte) uint16 {
	var sum uint32
	for i, value := range raw {
		if i%2 == 0 {
			sum += uint32(value) * 256
		} else {
			sum += uint32(value)
		}
		if sum > 65535 {
			sum -= 65535
		}
	}
	return 65535 - uint16(sum)
}
