//go:build linux

package bridge

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	xdns "github.com/xtls/xray-core/features/dns"
)

func mixedDNSConfig(t *testing.T, port int, systemDefault bool) []byte {
	t.Helper()
	return loadMixedDNSConfig(t, "../../../tests/data/xray/dns/mixed-udp-system/reality-1.json", port, systemDefault)
}

func TestUDPStopMixedResolver(t *testing.T) {
	setup(t)
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	config := mixedDNSConfig(t, peer.LocalAddr().(*net.UDPAddr).Port, false)
	// Имена .test и .local Xray направляет к системному резолверу.
	checkUDPStopResolver(t, config, peer, "one.via.example.org.", "two.via.example.org.")
}

func TestUDPStopMixedResolverRoutes(t *testing.T) {
	setup(t)
	received := make(chan string, 8)
	port := udpDNS(t, func(raw []byte) []byte {
		q := new(dns.Msg)
		if err := q.Unpack(raw); err != nil || len(q.Question) != 1 || q.Question[0].Qtype != dns.TypeA {
			return nil
		}
		name := q.Question[0].Name
		select {
		case received <- name:
		default:
			return nil
		}
		a := new(dns.Msg).SetReply(q)
		if name == "localhost." {
			a.Rcode = dns.RcodeNameError
		} else {
			a.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 7)}}
		}
		data, err := a.Pack()
		if err != nil {
			return nil
		}
		return data
	})
	start := func(systemDefault bool) {
		t.Helper()
		if err := Start(mixedDNSConfig(t, port, systemDefault), NoTun, nil); err != nil {
			t.Fatal(err)
		}
		resolver, ok := current.GetFeature(xdns.ClientType()).(*sessionDNS)
		if !ok || !resolver.MayUseSystemResolver() {
			t.Fatal("не учтён системный резолвер смешанной политики")
		}
	}
	checkQuery := func(want string) {
		t.Helper()
		select {
		case name := <-received:
			if name != want {
				t.Fatalf("UDP-запрос %q вместо %q", name, want)
			}
		case <-time.After(time.Second):
			t.Fatalf("UDP-сервер не получил %q", want)
		}
	}
	start(false)
	if ip := mixedDNSPacket(t, current, "localhost.", dns.RcodeSuccess); !ip.IsLoopback() {
		t.Fatalf("системное правило: %v", ip)
	}
	for _, name := range []string{"explicit.via.example.org.", "default.example.org."} {
		if ip := mixedDNSPacket(t, current, name, dns.RcodeSuccess); !ip.Equal(net.IPv4(192, 0, 2, 7)) {
			t.Fatalf("UDP для %q: %v", name, ip)
		}
		checkQuery(name)
	}
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
	start(true)
	mixedDNSPacket(t, current, "localhost.", dns.RcodeNameError)
	checkQuery("localhost.")
}

func TestUDPStopMixedResolverRejectsTunTakeover(t *testing.T) {
	setup(t)
	var config map[string]any
	if err := json.Unmarshal(mixedDNSConfig(t, 10553, false), &config); err != nil {
		t.Fatal(err)
	}
	config["inbounds"] = []any{map[string]any{
		"tag": "tun-in", "protocol": "tun", "settings": map[string]any{
			"mtu": 1500, "gateway": []string{"172.19.0.1/30"}, "autoSystemDnsToGateway": true,
		},
	}}
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := build(data); err == nil || !strings.Contains(err.Error(), "мост:") || !strings.Contains(err.Error(), "autoSystemDnsToGateway") {
		t.Fatalf("переназначение DNS в TUN должно отклоняться до запуска: %v", err)
	}
}
