//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPacketMetricsPrivateSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "counts")
	m := newPacketMetrics(path)
	if !m.validPath() || m.snapshot() != "v1 0 0 0 0\n" { t.Fatal("invalid initial snapshot") }
	m.record(unix.AF_INET, true)
	m.record(unix.AF_INET, false)
	m.record(unix.AF_INET6, true)
	m.record(unix.AF_INET6, false)
	m.record(unix.AF_INET6, false)
	m.record(unix.AF_UNIX, true)
	if err := m.publish(); err != nil { t.Fatal(err) }
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "v1 2 3 1 1\n" { t.Fatalf("snapshot %q: %v", got, err) }
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 { t.Fatalf("private mode: %v %v", info, err) }
	m.record(unix.AF_INET6, false)
	if err := m.publish(); err != nil { t.Fatal(err) }
	got, err = os.ReadFile(path)
	if err != nil || string(got) != "v1 2 4 1 1\n" { t.Fatalf("second snapshot %q: %v", got, err) }
}

func TestPacketMetricsRejectsNonCanonicalPath(t *testing.T) {
	for _, path := range []string{"", "/", "relative", "/tmp/../counts", "/tmp//counts", "/tmp/counts/"} {
		if newPacketMetrics(path).validPath() { t.Fatalf("accepted %q", path) }
	}
}
