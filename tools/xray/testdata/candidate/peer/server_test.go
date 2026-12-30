//go:build linux

package bridge

import (
	"testing"

	"github.com/xtls/xray-core/core"
)

// В этом процессе только штатный сервер. Контроллер сокетов и
// экспериментальные адаптеры DPpass здесь не регистрируются.
func startTestXray(t *testing.T, config string) {
	t.Helper()
	server, err := core.StartInstance("json", []byte(config))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
	})
}
