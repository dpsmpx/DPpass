//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// Counts successful sends of verdicts to the kernel socket, not proof that
// the kernel delivered the packets or that a service is accessible.
type packetMetrics struct {
	path string
	accepted4 atomic.Uint64
	accepted6 atomic.Uint64
	changed4 atomic.Uint64
	changed6 atomic.Uint64
}

func newPacketMetrics(path string) *packetMetrics { return &packetMetrics{path: path} }

func (m *packetMetrics) validPath() bool {
	return filepath.IsAbs(m.path) && m.path != "/" && filepath.Clean(m.path) == m.path
}

func (m *packetMetrics) record(family byte, changed bool) {
	switch family {
	case unix.AF_INET:
		m.accepted4.Add(1)
		if changed { m.changed4.Add(1) }
	case unix.AF_INET6:
		m.accepted6.Add(1)
		if changed { m.changed6.Add(1) }
	}
}

func (m *packetMetrics) snapshot() string {
	// Load the subsets first; accepted counts are incremented first.
	c4, c6 := m.changed4.Load(), m.changed6.Load()
	a4, a6 := m.accepted4.Load(), m.accepted6.Load()
	return fmt.Sprintf("v1 %d %d %d %d\n", a4, a6, c4, c6)
}

func (m *packetMetrics) publish() error {
	tmp, err := os.CreateTemp(filepath.Dir(m.path), ".root-packet-metrics-")
	if err != nil { return err }
	defer os.Remove(tmp.Name())
	_, err = tmp.WriteString(m.snapshot())
	closeErr := tmp.Close()
	if err != nil { return err }
	if closeErr != nil { return closeErr }
	return os.Rename(tmp.Name(), m.path)
}

// Never put file I/O or diagnostic failure on the verdict send path.
func (m *packetMetrics) publishLoop(ctx context.Context) {
	_ = m.publish()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = m.publish()
		}
	}
}
