//go:build linux

package bridge

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	xdns "github.com/xtls/xray-core/features/dns"
)

// Берём политику и маршруты из эталона CorpusTest. TUN не поднимаем.
// До UDP-сервера можно добраться только по правилу dns:remote → proxy.
// Подмена профиля на freedom допустима только для адреса на loopback.
func mixedDNSConfig(t *testing.T, port int, systemDefault bool) []byte {
	t.Helper()
	data, err := os.ReadFile("../../../tests/data/xray/dns/mixed-udp-system/reality-1.json")
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	policy := config["dns"].(map[string]any)
	servers := policy["servers"].([]any)
	if len(servers) != 3 {
		t.Fatalf("ожидались два правила и сервер по умолчанию: %v", servers)
	}
	for _, item := range servers {
		server := item.(map[string]any)
		switch server["address"] {
		case "127.0.0.1":
			server["port"] = port
		case "localhost":
		default:
			t.Fatalf("адрес вне стенда: %v", server["address"])
		}
	}
	if systemDefault {
		// У localhost всегда есть локальный ответ. Переход на системный
		// сервер после отказа UDP выдал бы этот адрес приложению.
		servers[0].(map[string]any)["domains"] = []string{"full:localhost"}
		local := servers[1].(map[string]any)
		delete(local, "domains")
		delete(local, "skipFallback")
		policy["servers"] = servers[:2]
	}
	delete(config, "inbounds")
	outbounds := []any{
		map[string]string{"tag": "block", "protocol": "blackhole"},
		map[string]string{"tag": "proxy", "protocol": "freedom"},
	}
	for _, out := range config["outbounds"].([]any) {
		if out.(map[string]any)["tag"] == "dns-out" {
			outbounds = append(outbounds, out)
		}
	}
	config["outbounds"] = outbounds
	data, err = json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	return data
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

// Полный DNS-пакет от входа с меткой tun-in через правило перехвата
// компилятора. Задействованы обычные диспетчер и dns-out Xray без fd TUN.
func mixedDNSPacket(t *testing.T, name string, wantCode int) net.IP {
	t.Helper()
	ctx, cancel := context.WithTimeout(serviceContext("tun-in"), 3*time.Second)
	defer cancel()
	conn, err := core.Dial(ctx, current, xnet.UDPDestination(xnet.ParseAddress("172.19.0.2"), 53))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	q := new(dns.Msg).SetQuestion(name, dns.TypeA)
	data, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(data); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 2048)
	n, err := conn.Read(raw)
	if err != nil {
		t.Fatal(err)
	}
	a := new(dns.Msg)
	if err := a.Unpack(raw[:n]); err != nil {
		t.Fatal(err)
	}
	if !a.Response || a.Id != q.Id || a.Rcode != wantCode || len(a.Question) != 1 || a.Question[0] != q.Question[0] {
		t.Fatalf("неверный ответ DNS для %s: %v", name, a)
	}
	if wantCode != dns.RcodeSuccess {
		if len(a.Answer) != 0 {
			t.Fatalf("получен адрес при отказе DNS: %v", a.Answer)
		}
		return nil
	}
	if len(a.Answer) == 0 {
		t.Fatalf("нет ответа для %s", name)
	}
	answer, ok := a.Answer[0].(*dns.A)
	if !ok || answer.Hdr.Name != name {
		t.Fatalf("ожидалась запись A для %s: %v", name, a.Answer)
	}
	return answer.A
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
	if ip := mixedDNSPacket(t, "localhost.", dns.RcodeSuccess); !ip.IsLoopback() {
		t.Fatalf("системное правило: %v", ip)
	}
	for _, name := range []string{"explicit.via.example.org.", "default.example.org."} {
		if ip := mixedDNSPacket(t, name, dns.RcodeSuccess); !ip.Equal(net.IPv4(192, 0, 2, 7)) {
			t.Fatalf("UDP для %q: %v", name, ip)
		}
		checkQuery(name)
	}
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
	start(true)
	mixedDNSPacket(t, "localhost.", dns.RcodeNameError)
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
