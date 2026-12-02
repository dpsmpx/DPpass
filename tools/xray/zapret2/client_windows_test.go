//go:build windows

package zapret2

import "testing"

func TestWindowsPlannerSocketUnavailable(t *testing.T) {
	if err := SetPlannerSocket(""); err != nil {
		t.Fatalf("clearing unavailable planner: %v", err)
	}
	if err := SetPlannerSocket("/tmp/planner.sock"); err == nil {
		t.Fatal("Windows accepted an unavailable Alpine planner")
	}
}
