//go:build linux

package bridge

import (
	"bytes"
	"testing"
)

func TestSocks4BridgeProtectedExchange(t *testing.T) {
	for _, tc := range []struct {
		name      string
		remoteDNS bool
	}{
		{"ipv4", false},
		{"remote-dns", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testSocks4BridgeProtectedExchange(t, tc.remoteDNS)
		})
	}
}

func testSocks4BridgeProtectedExchange(t *testing.T, remoteDNS bool) {
	setup(t)
	peer := serveSocks4Echo(t, remoteDNS, "../../../tests/data/network/socks4-echo.json")
	config := peer.config
	if full, err := Validate(config); err != nil || !full {
		t.Fatalf("validation: %v %v", full, err)
	}
	if peer.accepted.Load() != 0 {
		t.Fatal("validation opened network")
	}
	for _, tc := range []struct {
		name  string
		allow bool
	}{
		{"allowed", true}, {"refused", false}, {"restart", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := peer.accepted.Load()
			protector := &recorder{allow: tc.allow, fds: make(chan int, 8)}
			if err := Start(config, NoTun, protector); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := Stop(); err != nil {
					t.Error(err)
				}
			}()
			generation := DNSProbeGeneration()
			if err := exchangeBridgeEchoSizes(peer.target, peer.sizes); (err == nil) != tc.allow {
				t.Fatalf("echo: %v", err)
			}
			if len(protector.fds) == 0 {
				t.Fatal("no protected dial")
			}
			after := peer.accepted.Load()
			if tc.allow && after != before+1 || !tc.allow && after != before {
				t.Fatal("unexpected proxy connections")
			}
			protectedBefore := len(protector.fds)
			for _, target := range peer.unsupported {
				if err := exchangeBridgeEcho(target); err == nil {
					t.Fatal("unsupported target succeeded")
				}
			}
			if peer.accepted.Load() != after || len(protector.fds) != protectedBefore {
				t.Fatal("unsupported target attempted protected dial")
			}
			var payload int64
			if tc.allow {
				payload = peer.payloadBytes
			}
			checkSocks4Traffic(t, generation, payload)
		})
	}
}

func checkSocks4Traffic(t *testing.T, generation, want int64) {
	t.Helper()
	waitSocks4Traffic(t, want, func() (int64, int64) {
		up, down, ok := Traffic()
		if !ok || generation == 0 || DNSProbeGeneration() != generation {
			t.Fatal("сеанс SOCKS4 сменился при проверке трафика")
		}
		return up, down
	})
}

func TestSocks4BridgeConfigRejectsUnsupportedFields(t *testing.T) {
	setup(t)
	for _, config := range []string{
		`{"address":"example.test","port":1080,"remote_dns":true}`,
		`{"address":"127.0.0.1","port":1080}`,
		`{"address":"127.0.0.1","port":1080,"remote_dns":true,"password":"test"}`,
		`{"address":"0.0.0.0","port":1080,"remote_dns":false}`,
	} {
		if _, err := decodeSocks4Config([]byte(config)); err == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
	raw := socks4BridgeConfig(1080, true)
	for _, invalid := range [][]byte{
		bytes.Replace(raw, []byte(`"tag":"proxy"`), []byte(`"tag":"other"`), 1),
		bytes.Replace(raw, []byte(`"settings":{`), []byte(`"streamSettings":{"network":"tcp"},"settings":{`), 1),
	} {
		if _, err := Validate(invalid); err == nil {
			t.Fatal("unsupported outbound accepted")
		}
	}
}

func TestSocks4Stop(t *testing.T) {
	for _, tc := range []struct {
		name      string
		connected bool
	}{{"handshake", false}, {"connected", true}} {
		t.Run(tc.name, func(t *testing.T) {
			setup(t)
			listener, config := listenSocks4(t)
			protector := &recorder{allow: true, fds: make(chan int, 8)}
			if err := Start(config, NoTun, protector); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = Stop() })
			openSocks4Stream(t, listener, current, tc.connected)
			checkClosed := checkProtectedSocketAfterStop(t, protector)
			if err := Stop(); err != nil {
				t.Fatal(err)
			}
			checkClosed()
		})
	}
}
