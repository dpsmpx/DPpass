//go:build linux

package bridge

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

func socks4BridgeConfig(port int, remoteDNS bool) []byte {
	return []byte(fmt.Sprintf(`{
		"log":{"loglevel":"none"},"stats":{},
		"policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
		"outbounds":[{"tag":"proxy","protocol":"dppass:socks4","settings":{
			"address":"127.0.0.1","port":%d,"user_id":"test","remote_dns":%t
		}}]
	}`, port, remoteDNS))
}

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
	data, err := os.ReadFile("../../../tests/data/network/socks4-echo.json")
	if err != nil {
		t.Fatal(err)
	}
	var echo struct {
		Sizes        []int
		PayloadBytes int64
	}
	if err := json.Unmarshal(data, &echo); err != nil {
		t.Fatal(err)
	}
	if len(echo.Sizes) != 4 || echo.PayloadBytes != 3792 {
		t.Fatal("неполный сценарий SOCKS4")
	}
	want := append([]byte{4, 1, 0, 80, 192, 0, 2, 1}, []byte("test\x00")...)
	target := xnet.TCPDestination(xnet.ParseAddress("192.0.2.1"), 80)
	if remoteDNS {
		want = append([]byte{4, 1, 0, 80, 0, 0, 0, 1}, []byte("test\x00example.test\x00")...)
		target = xnet.TCPDestination(xnet.DomainAddress("example.test"), 80)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var accepted atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10*time.Second))
				req := make([]byte, len(want))
				if _, err := io.ReadFull(conn, req); err != nil || !bytes.Equal(req,want) {
					return
				}
				if _, err := conn.Write([]byte{0,90,0,0,0,0,0,0}); err != nil {
					return
				}
				_, _ = io.Copy(conn,conn)
			}()
		}
	}()
	defer func(){ _ = listener.Close(); <-done }()
	config := socks4BridgeConfig(listener.Addr().(*net.TCPAddr).Port, remoteDNS)
	if full, err := Validate(config); err != nil || !full {
		t.Fatalf("validation: %v %v",full,err)
	}
	if accepted.Load()!=0 { t.Fatal("validation opened network") }
	for _, tc := range []struct{ name string; allow bool }{
		{"allowed",true},{"refused",false},{"restart",true},
	} {
		t.Run(tc.name,func(t *testing.T){
			before:=accepted.Load()
			protector:=&recorder{allow:tc.allow,fds:make(chan int,8)}
			if err:=Start(config,NoTun,protector);err!=nil { t.Fatal(err) }
			defer func(){ if err:=Stop();err!=nil { t.Error(err) } }()
			generation := DNSProbeGeneration()
			if err:=exchangeBridgeEchoSizes(target, echo.Sizes); (err==nil)!=tc.allow { t.Fatalf("echo: %v",err) }
			if len(protector.fds)==0 { t.Fatal("no protected dial") }
			after:=accepted.Load()
			if tc.allow && after!=before+1 || !tc.allow && after!=before { t.Fatal("unexpected proxy connections") }
			unsupported := []xnet.Destination{
				xnet.UDPDestination(xnet.LocalHostIP, 80),
				xnet.TCPDestination(xnet.ParseAddress("2001:db8::1"), 80),
			}
			if !remoteDNS {
				unsupported = append(unsupported, xnet.TCPDestination(xnet.DomainAddress("example.test"), 80))
			}
			protectedBefore := len(protector.fds)
			for _, target := range unsupported {
				if err:=exchangeBridgeEcho(target);err==nil { t.Fatal("unsupported target succeeded") }
			}
			if accepted.Load()!=after || len(protector.fds)!=protectedBefore { t.Fatal("unsupported target attempted protected dial") }
			var payload int64
			if tc.allow {
				payload = echo.PayloadBytes
			}
			checkSocks4Traffic(t, generation, payload)
		})
	}
}

// В WriteAllBytes ядро прибавляет байты после Write. Эхо от loopback
// может вернуться раньше. Повторяем только чтение статистики сеанса.
func checkSocks4Traffic(t *testing.T, generation, want int64) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		up, down, ok := Traffic()
		if !ok || generation == 0 || DNSProbeGeneration() != generation {
			t.Fatal("сеанс SOCKS4 сменился при проверке трафика")
		}
		if up == want && down == want {
			return
		}
		if up > want || down > want || !time.Now().Before(deadline) {
			t.Fatalf("трафик SOCKS4 %d / %d, ожидалось по %d байт", up, down, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestSocks4BridgeConfigRejectsUnsupportedFields(t *testing.T) {
	setup(t)
	for _, config:=range []string{
		`{"address":"example.test","port":1080,"remote_dns":true}`,
		`{"address":"127.0.0.1","port":1080}`,
		`{"address":"127.0.0.1","port":1080,"remote_dns":true,"password":"test"}`,
		`{"address":"0.0.0.0","port":1080,"remote_dns":false}`,
	} {
		if _,err:=decodeSocks4Config([]byte(config));err==nil { t.Fatal("invalid configuration accepted") }
	}
	raw:=socks4BridgeConfig(1080,true)
	for _, invalid:=range [][]byte{
		bytes.Replace(raw,[]byte(`"tag":"proxy"`),[]byte(`"tag":"other"`),1),
		bytes.Replace(raw,[]byte(`"settings":{`),[]byte(`"streamSettings":{"network":"tcp"},"settings":{`),1),
	} {
		if _,err:=Validate(invalid);err==nil { t.Fatal("unsupported outbound accepted") }
	}
}
