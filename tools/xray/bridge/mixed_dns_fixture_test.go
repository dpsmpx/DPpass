//go:build linux

package bridge

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"testing"
	"time"

	"github.com/miekg/dns"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

// Берём политику и маршруты из эталона CorpusTest. TUN не поднимаем.
// До UDP-сервера можно добраться только по правилу dns:remote → proxy.
// Подмена профиля на freedom допустима только для адреса на loopback.
func loadMixedDNSConfig(t *testing.T, path string, port int, systemDefault bool) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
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

// Полный DNS-пакет от входа с меткой tun-in через правило перехвата
// компилятора. Задействованы обычные диспетчер и dns-out Xray без fd TUN.
func mixedDNSPacket(t *testing.T, inst *core.Instance, name string, wantCode int) net.IP {
	t.Helper()
	ctx, cancel := context.WithTimeout(serviceContext("tun-in"), 3*time.Second)
	defer cancel()
	conn, err := core.Dial(ctx, inst, xnet.UDPDestination(xnet.ParseAddress("172.19.0.2"), 53))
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
