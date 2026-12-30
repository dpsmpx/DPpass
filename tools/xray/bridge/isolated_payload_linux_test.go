//go:build linux

package bridge

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

// Сокеты и статистика сервера изолированы от контроллера клиента.
// Готовность подтверждается через отдельный дескриптор после Start.
func startIsolatedPayloadPeer(t *testing.T, peer, config string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	ready, signal, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer ready.Close()
	defer signal.Close()
	cmd := exec.CommandContext(ctx, peer, "-test.run=^TestIsolatedPayloadPeer$", "-test.timeout=80s")
	cmd.ExtraFiles = []*os.File{signal}
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	signal.Close()
	t.Cleanup(func() {
		// EOF останавливает сервер. Гонка, тайм-аут или ошибка при его
		// остановке должны завершить родительский тест с ошибкой.
		_ = input.Close()
		if err := cmd.Wait(); err != nil {
			t.Errorf("ошибка отдельного процесса сервера: %v\n%s", err, output.String())
		}
	})
	if _, err := io.WriteString(input, config+"\n"); err != nil {
		t.Fatal(err)
	}
	var status [1]byte
	if _, err := io.ReadFull(ready, status[:]); err != nil || status[0] != 1 {
		t.Fatalf("сервер не подтвердил запуск: %v", err)
	}
}
