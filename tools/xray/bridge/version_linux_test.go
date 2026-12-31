//go:build linux

package bridge

import "testing"

func TestVersionIsPinnedCore(t *testing.T) {
	if v := Version(); v != "26.11.9" {
		t.Fatalf("в мост вкомпилирован Xray %s, а закреплён 26.11.9 (D-24)", v)
	}
}
