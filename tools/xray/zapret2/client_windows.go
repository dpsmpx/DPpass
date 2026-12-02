//go:build windows

package zapret2

import "errors"

// SetPlannerSocket preserves the shared JNI contract on Windows. The Alpine
// Unix-socket planner is unavailable; an explicit request must fail closed.
func SetPlannerSocket(path string) error {
	if path != "" {
		return errors.New("Alpine planner is unavailable on Windows")
	}
	return nil
}
