//go:build linux || windows

package bridge

import (
	"os"
	"path/filepath"
	"testing"
)

// native.py запускает bridge.test.exe из tools/xray, go test — из bridge.
// Под Wine в дочерних процессах сохраняются те же каталог и окружение.
func readNetworkFixture(t *testing.T, name string) []byte {
	t.Helper()
	root := "../../.."
	if os.Getenv("DPPASS_TEST_UNDER_WINE") == "1" {
		root = "../.."
	}
	data, err := os.ReadFile(filepath.Join(root, "tests", "data", "network", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}
