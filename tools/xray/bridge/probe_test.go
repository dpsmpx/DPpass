//go:build linux

package bridge

import (
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

// Проба DNS через proxy работающего ядра (D-32). Исходящий proxy в тестах
// — freedom: «сервер профиля» здесь сама ОС хоста, а серверы DNS — на
// loopback. Проверяется договор пробы: путь — через proxy и защитника, в
// обход правил; сертификат DoH проверяется; исходы различаются.

// answerTo — ответ DNS на запрос q: тот же id и вопрос, флаг QR.
func answerTo(q []byte) []byte {
	a := append([]byte(nil), q...)
	a[2] |= 0x80
	return a
}

func udpDNS(t *testing.T, reply func(q []byte) []byte) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveProbeUDP(t, pc, reply)
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func serveProbeUDP(t *testing.T, pc net.PacketConn, reply func([]byte) []byte) {
	t.Helper()
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if a := reply(buf[:n]); a != nil {
				_, _ = pc.WriteTo(a, from)
			}
		}
	}()
}

func tcpDNS(t *testing.T) int {
	t.Helper()
	return tcpDNSReply(t, answerTo)
}

func tcpDNSReply(t *testing.T, reply func([]byte) []byte) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveProbeTCP(t, l, reply)
	return l.Addr().(*net.TCPAddr).Port
}

func serveProbeTCP(t *testing.T, l net.Listener, reply func([]byte) []byte) {
	t.Helper()
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				var n uint16
				if binary.Read(c, binary.BigEndian, &n) != nil {
					return
				}
				q := make([]byte, n)
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				a := reply(q)
				_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...))
			}()
		}
	}()
}

// doh — сервер DoH на loopback с самоподписанным сертификатом; корни — его.
func doh(t *testing.T, status int) (string, *x509.CertPool) {
	t.Helper()
	return dohReply(t, status, answerTo)
}

func dohReply(t *testing.T, status int, reply func([]byte) []byte) (string, *x509.CertPool) {
	t.Helper()
	return dohResponse(t, status, reply, http.Header{"Content-Type": {"application/dns-message"}})
}

func dohResponse(t *testing.T, status int, reply func([]byte) []byte, headers http.Header) (string, *x509.CertPool) {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" || len(q) < 12 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		for key, values := range headers {
			w.Header()[key] = values
		}
		_, _ = w.Write(reply(q))
	}))
	t.Cleanup(s.Close)
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	return s.URL + "/dns-query", roots
}

func withRoots(t *testing.T, roots *x509.CertPool) {
	t.Helper()
	probeRoots = roots
	t.Cleanup(func() { probeRoots = nil })
}

// startProxy — ядро без входов; правило отправляет loopback в block:
// проба обязана пройти через proxy мимо правил.
func startProxy(t *testing.T) *recorder {
	t.Helper()
	setup(t)
	p := &recorder{allow: true, fds: make(chan int, 16)}
	rules := `"routing": {"rules": [{"ip": ["127.0.0.0/8"], "outboundTag": "block"}]}`
	if err := Start(cfg("", rules), NoTun, p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestProbeGoesThroughProxyPastRules(t *testing.T) {
	cases := map[string]func(t *testing.T) string{
		"udp": func(t *testing.T) string { return "udp://127.0.0.1:" + strconv.Itoa(udpDNS(t, answerTo)) },
		"tcp": func(t *testing.T) string { return "tcp://127.0.0.1:" + strconv.Itoa(tcpDNS(t)) },
		"doh": func(t *testing.T) string {
			u, roots := doh(t, http.StatusOK)
			withRoots(t, roots)
			return u
		},
	}
	for name, target := range cases {
		t.Run(name, func(t *testing.T) {
			p := startProxy(t)
			r := ProbeDNS(target(t), 5*time.Second)
			if r.Outcome != ProbeOK || r.Received == 0 {
				t.Fatalf("проба через proxy: %v", r)
			}
			select {
			case <-p.fds:
			default:
				t.Fatal("сокет пробы прошёл мимо защитника")
			}
		})
	}
}

// Во всех случаях тело содержит правильный ответ на наш запрос.
func TestProbeDoHHeaders(t *testing.T) {
	const media = "application/dns-message"
	for _, tt := range []struct {
		name             string
		types, encodings []string
		want             ProbeOutcome
	}{
		{"valid", []string{media}, nil, ProbeOK},
		{"parameters", []string{"Application/DNS-Message; v=1"}, []string{"Identity"}, ProbeOK},
		{"missing", nil, nil, ProbeBadAnswer},
		{"wrong", []string{"text/private-marker"}, nil, ProbeBadAnswer},
		{"invalid", []string{media + "; private-marker"}, nil, ProbeBadAnswer},
		{"duplicate", []string{media, media}, nil, ProbeBadAnswer},
		{"conflict", []string{media, "text/private-marker"}, nil, ProbeBadAnswer},
		{"encoded", []string{media}, []string{"gzip"}, ProbeBadAnswer},
		{"multiple", []string{media}, []string{"identity", "gzip"}, ProbeBadAnswer},
		{"large", []string{media + "; v=" + strings.Repeat("a", 65536)}, nil, ProbeBadAnswer},
	} {
		t.Run(tt.name, func(t *testing.T) {
			target, roots := dohResponse(t, http.StatusOK, answerTo, http.Header{
				"Content-Type": tt.types, "Content-Encoding": tt.encodings,
			})
			withRoots(t, roots)
			startProxy(t)
			r := ProbeDNSForGeneration(DNSProbeGeneration(), target, 3*time.Second)
			if r.Outcome != tt.want || r.Received == 0 || strings.Contains(r.String(), "private-marker") {
				t.Fatalf("ожидался исход %d, получено %v", tt.want, r)
			}
		})
	}
}

type unexpectedRead struct{ t *testing.T }

func (r unexpectedRead) Read([]byte) (int, error) {
	r.t.Error("попытка дочитать отвергнутый ответ DoH")
	return 0, io.ErrNoProgress
}

func TestProbeDoHResponseLimits(t *testing.T) {
	const prefix = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
	const padding = prefix + "X-Pad: "
	full := strings.Repeat("x", maxDNSMessage)
	header := padding + strings.Repeat("a", maxDoHHeaders-len(padding)-4)
	chunked := prefix + "Transfer-Encoding: chunked\r\n\r\n"
	for _, tt := range []struct {
		name, response string
		valid          bool
	}{
		{"exact", header + "\r\n\r\n" + full, true},
		{"large-header", header + "a\r\n\r\n" + full, false},
		{"malformed", prefix + "private-marker\r\n\r\n" + full, false},
		{"length", prefix + "Content-Length: 65535\r\n\r\n" + full, true},
		{"short", prefix + "Content-Length: 65535\r\n\r\nx", false},
		{"long", prefix + "\r\n" + full + "x", false},
		{"chunked", chunked + "ffff\r\n" + full + "\r\n0\r\n\r\n", true},
		{"chunked-extra", chunked + "ffff\r\n" + full + "\r\n1\r\nx\r\n0\r\n\r\n", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readDoHResponse(strings.NewReader(tt.response), &http.Request{Method: http.MethodPost, Close: true})
			if (err == nil) != tt.valid || tt.valid && string(got) != full || err != nil && strings.Contains(err.Error(), "private-marker") {
				t.Fatalf("получено %d байт, ошибка %v", len(got), err)
			}
		})
	}
	// После отказа не ждём, пока сервер пришлёт остаток тела.
	for _, response := range []string{
		prefix + "Content-Length: 65536\r\n\r\n",
		chunked + "10000\r\n" + full + "x\r\n",
		"HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n",
	} {
		r := io.MultiReader(strings.NewReader(response), unexpectedRead{t})
		if _, err := readDoHResponse(r, &http.Request{Method: http.MethodPost, Close: true}); err == nil {
			t.Error("ожидался отказ")
		}
	}
}

// T5: сертификат сервера DoH проверяется всегда — чужой корень, отказ TLS.
func TestProbeVerifiesDoHCertificate(t *testing.T) {
	u, _ := doh(t, http.StatusOK)
	startProxy(t)
	if r := ProbeDNS(u, 5*time.Second); r.Outcome != ProbeTLS {
		t.Fatalf("самоподписанный сертификат без своего корня: ожидался ProbeTLS, получено %v", r)
	}
}

func TestProbeTellsBadAnswerFromSilence(t *testing.T) {
	startProxy(t)
	wrongID := udpDNS(t, func(q []byte) []byte {
		a := answerTo(q)
		a[0] ^= 0xff
		return a
	})
	if r := ProbeDNS("udp://127.0.0.1:"+strconv.Itoa(wrongID), 3*time.Second); r.Outcome != ProbeBadAnswer {
		t.Errorf("ответ с чужим id: ожидался ProbeBadAnswer, получено %v", r)
	}
	u, roots := doh(t, http.StatusForbidden)
	withRoots(t, roots)
	if r := ProbeDNS(u, 3*time.Second); r.Outcome != ProbeBadAnswer {
		t.Errorf("DoH ответил 403: ожидался ProbeBadAnswer, получено %v", r)
	}
	silent := udpDNS(t, func([]byte) []byte { return nil })
	if r := ProbeDNS("udp://127.0.0.1:"+strconv.Itoa(silent), 500*time.Millisecond); r.Outcome != ProbeUnreachable {
		t.Errorf("сервер молчит, ни байта: ожидался ProbeUnreachable, получено %v", r)
	}
	closed := freeTCPPort(t)
	r := ProbeDNS("tcp://127.0.0.1:"+strconv.Itoa(closed), 3*time.Second)
	if r.Outcome != ProbeUnreachable {
		t.Errorf("порт закрыт: ожидался ProbeUnreachable, получено %v", r)
	}
	// Причина — от исходящего proxy, а не только «закрытый канал» пробы.
	var of *outboundFailure
	if !errors.As(r.Err, &of) || !strings.Contains(r.Err.Error(), "исходящий proxy: ") || !strings.Contains(r.Err.Error(), "refused") {
		t.Errorf("порт закрыт: в причине нет ошибки исходящего proxy, получено %v", r)
	}
	t.Logf("причина отказа: %v", r.Err)
}

// Рукопожатие TLS прошло, ответа HTTP нет — данные не идут (L7).
func TestProbeStallsAfterHandshake(t *testing.T) {
	// Обработчик молчит дольше срока пробы. Закрытие соединения клиентом
	// ядро передаёт серверу не сразу, поэтому ожидание ограничено.
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(1500 * time.Millisecond):
		}
	}))
	s.StartTLS()
	t.Cleanup(s.Close)
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	withRoots(t, roots)
	startProxy(t)
	r := ProbeDNS(s.URL+"/dns-query", 700*time.Millisecond)
	if r.Outcome != ProbeStalled || r.Received == 0 {
		t.Fatalf("ответа после рукопожатия нет: ожидался ProbeStalled с принятыми байтами, получено %v", r)
	}
}

func TestProbeContract(t *testing.T) {
	setup(t)
	if r := ProbeDNS("udp://127.0.0.1:53", time.Second); r.Outcome != ProbeNotRunning {
		t.Errorf("ядро не запущено: ожидался ProbeNotRunning, получено %v", r)
	}
	startProxy(t)
	for _, bad := range []string{"", "dns://127.0.0.1", "udp://", "https://127.0.0.1:99999/x"} {
		if r := ProbeDNS(bad, time.Second); r.Outcome != ProbeContract {
			t.Errorf("цель %q: ожидался отказ договора, получено %v", bad, r)
		}
	}
	if r := ProbeDNS("udp://127.0.0.1:53", 0); r.Outcome != ProbeContract {
		t.Errorf("нулевой срок: ожидался ProbeContract, получено %v", r)
	}
}

// Цель с адресом IPv6 в скобках (проба выхода IPv6 через сервер, D-66): хост —
// адрес IPv6 без скобок, а не имя; порт — свой или по схеме.
func TestProbeTargetWithIPv6Literal(t *testing.T) {
	cases := []struct {
		target string
		host   string
		port   int
	}{
		{"tcp://[2606:4700:4700::1111]:53", "2606:4700:4700::1111", 53},
		{"tcp://[2001:db8::1]", "2001:db8::1", 53},
		{"udp://[::1]:5353", "::1", 5353},
	}
	for _, c := range cases {
		u, err := url.Parse(c.target)
		if err != nil {
			t.Fatalf("%s: %v", c.target, err)
		}
		host, port, err := hostPort(u, 53)
		if err != nil || host != c.host || port != c.port {
			t.Errorf("%s: получено %q:%d (%v), ожидалось %q:%d", c.target, host, port, err, c.host, c.port)
		}
		if a := xnet.ParseAddress(host); a.Family() != xnet.AddressFamilyIPv6 {
			t.Errorf("%s: адрес %v — не IPv6", c.target, a)
		}
	}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// D-32 measures delivery of one DNS reply, including REFUSED or a
// correctly encoded TC response. A partial wire message is different.
func TestProbeDNSReplyBoundaries(t *testing.T) {
	q, id := dnsQuery()
	for _, tc := range []struct {
		name         string
		flags, rcode byte
	}{
		{"complete", 0, 0}, {"refused", 0, 5}, {"truncation-signalled", 2, 0},
	} {
		a := answerTo(q)
		a[2] |= tc.flags
		a[3] |= tc.rcode
		if err := checkAnswer(a, id); err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	otherOpcode := answerTo(q)
	otherOpcode[2] |= 1 << 3
	if checkAnswer(otherOpcode, id) == nil {
		t.Error("accepted a response for a different operation")
	}
	// NS record with a compressed owner name and a compressed label suffix.
	rr := []byte{0xc0, 12, 0, 2, 0, 1, 0, 0, 0, 60, 0, 5, 2, 'n', 's', 0xc0, 12}
	for _, count := range []int{7, 9, 11} {
		a := answerTo(q)
		a[count] = 1
		a = append(a, rr...)
		if err := checkAnswer(a, id); err != nil {
			t.Errorf("section %d: %v", count, err)
		}
		for _, flags := range []byte{0, 2} {
			a[2] |= flags
			for i := len(q); i < len(a); i++ {
				if checkAnswer(a[:i], id) == nil {
					t.Errorf("accepted incomplete section %d, flags %d, length %d", count, flags, i)
					break
				}
			}
		}
	}
}

func TestProbeRejectsMissingRecordsOverDoH(t *testing.T) {
	target, roots := dohReply(t, http.StatusOK, func(q []byte) []byte {
		a := answerTo(q)
		a[7] = 1 // The HTTP body ends before the advertised answer.
		return a
	})
	withRoots(t, roots)
	startProxy(t)
	if r := ProbeDNS(target, 3*time.Second); r.Outcome != ProbeBadAnswer || r.Received == 0 {
		t.Fatalf("incomplete DNS message over HTTPS: %v", r)
	}
}
