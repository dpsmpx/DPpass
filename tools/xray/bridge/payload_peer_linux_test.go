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

// Standard tests run both endpoints with the pinned core. In the race
// matrix only the peer uses the laboratory UDP fix. The client's binary,
// configuration and delivery assertions are the same in both runs.
func startPayloadPeer(t *testing.T, config string) {
	t.Helper()
	peer := os.Getenv("DPPASS_TLS_TEST_PEER")
	if peer == "" {
		startTestXray(t, config)
		return
	}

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
		// EOF asks the server to stop. A race, timeout or failed teardown
		// in that process must also fail the parent test.
		_ = input.Close()
		if err := cmd.Wait(); err != nil {
			t.Errorf("isolated peer: %v\n%s", err, output.String())
		}
	})
	if _, err := io.WriteString(input, config+"\n"); err != nil {
		t.Fatal(err)
	}
	var status [1]byte
	if _, err := io.ReadFull(ready, status[:]); err != nil || status[0] != 1 {
		t.Fatalf("isolated peer did not confirm startup: %v", err)
	}
}
