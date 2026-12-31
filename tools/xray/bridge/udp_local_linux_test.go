//go:build linux

package bridge

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

// Настоящие SOCKS5 и встроенный DNS Xray. Меняем только порты,
// чтобы не занимать фиксированные порты пользователя на хосте.
func udpStopFixture(t *testing.T) ([]byte, int, *net.UDPConn) {
	t.Helper()
	setup(t)
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	data, err := os.ReadFile("../../../tests/data/network/xray-udp-stop.json")
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	port := freeTCPPort(t)
	config["inbounds"].([]any)[0].(map[string]any)["port"] = port
	config["dns"].(map[string]any)["servers"].([]any)[0].(map[string]any)["port"] = peer.LocalAddr().(*net.UDPAddr).Port
	data, err = json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	return data, port, peer
}

func readStopPacket(t *testing.T, c *net.UDPConn) ([]byte, *net.UDPAddr) {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 2048)
	n, addr, err := c.ReadFromUDP(b)
	if err != nil {
		t.Fatal(err)
	}
	return b[:n], addr
}

func associateUDP(t *testing.T, port int) (net.Conn, *net.UDPAddr) {
	t.Helper()
	c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	handshake := func(request, prefix []byte, n int) []byte {
		t.Helper()
		if _, err := c.Write(request); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, n)
		if _, err := io.ReadFull(c, reply); err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(reply, prefix) {
			t.Fatalf("отказ SOCKS5: %x", reply)
		}
		return reply
	}
	handshake([]byte{5, 1, 2}, []byte{5, 2}, 2)
	handshake([]byte("\x01\x04test\x04test"), []byte{1, 0}, 2)
	reply := handshake([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}, []byte{5, 0, 0, 1, 127, 0, 0, 1}, 10)
	return c, &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(binary.BigEndian.Uint16(reply[8:]))}
}

func checkAssociationClosed(t *testing.T, control net.Conn, relay *net.UDPAddr) {
	t.Helper()
	if err := control.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := control.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Errorf("управляющее соединение после Stop: n=%d err=%v", n, err)
	}
	held, err := net.ListenUDP("udp4", relay)
	if err != nil {
		t.Fatal("порт UDP ASSOCIATE после Stop", err)
	}
	held.Close()
}

func TestUDPStopLocalSOCKS(t *testing.T) {
	config, port, peer := udpStopFixture(t)
	target := peer.LocalAddr().(*net.UDPAddr).Port
	header := []byte{0, 0, 0, 1, 127, 0, 0, 1, byte(target >> 8), byte(target)}
	t.Cleanup(func() { SetConnTracking(false) })
	for i := 0; i < 2; i++ {
		SetConnTracking(i == 1)
		if err := Start(config, NoTun, nil); err != nil {
			t.Fatal(err)
		}
		idle, unused := associateUDP(t, port)
		control, relay := associateUDP(t, port)
		client, err := net.DialUDP("udp4", nil, relay)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close() })
		send := func(msg string) *net.UDPAddr {
			t.Helper()
			if _, err := client.Write(append(header, msg...)); err != nil {
				t.Fatal(err)
			}
			got, src := readStopPacket(t, peer)
			if string(got) != msg {
				t.Fatalf("получен чужой пакет %q", got)
			}
			return src
		}
		msg := fmt.Sprintf("echo-%d", i)
		src := send(msg)
		if _, err := peer.WriteToUDP([]byte(msg), src); err != nil {
			t.Fatal(err)
		}
		got, _ := readStopPacket(t, client)
		if !bytes.Equal(got, append(header, msg...)) {
			t.Fatalf("неверный ответ %x", got)
		}
		src = send("pending")
		if err := Stop(); err != nil {
			t.Fatal(err)
		}
		if _, err := peer.WriteToUDP([]byte("late"), src); err != nil {
			t.Fatal(err)
		}
		checkAssociationClosed(t, control, relay)
		checkAssociationClosed(t, idle, unused)
		if err := client.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if n, err := client.Read(make([]byte, 64)); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("ответ клиенту после Stop: n=%d err=%v", n, err)
		}
	}
}

// Закрытие во время серии датаграмм. Барьер — доставка первого
// пакета конечному получателю. После Stop запись в UDP может вернуть
// ошибку или успешно отправить пакет на уже закрытый порт.
func TestUDPStopDuringBurst(t *testing.T) {
	config, port, peer := udpStopFixture(t)
	target := peer.LocalAddr().(*net.UDPAddr).Port
	data := []byte{0, 0, 0, 1, 127, 0, 0, 1, byte(target >> 8), byte(target), 'a'}
	if err := Start(config, NoTun, nil); err != nil {
		t.Fatal(err)
	}
	control, relay := associateUDP(t, port)
	c, err := net.DialUDP("udp4", nil, relay)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		for i := 0; i < 2000; i++ {
			if _, err := c.Write(data); err != nil {
				return
			}
		}
	}()
	readStopPacket(t, peer)
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
	<-exited
	checkAssociationClosed(t, control, relay)
}
