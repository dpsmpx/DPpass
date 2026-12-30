//go:build linux

package bridge

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/xtls/xray-core/infra/conf/serial"
	"google.golang.org/protobuf/proto"
)

func TestWorkerOutboundExactPlaceholder(t *testing.T) {
	var fixture struct {
		Placeholder json.RawMessage
		Rejected    []json.RawMessage
		BeforeBuild []json.RawMessage
	}
	if err := json.Unmarshal(readNetworkFixture(t, "xray-worker-binding.json"), &fixture); err != nil || len(fixture.Rejected) < 4 || len(fixture.BeforeBuild) < 3 {
		t.Fatal("неполный корпус заглушек", err)
	}
	check := func(raw string, valid, checkBuilt bool) {
		t.Helper()
		config, err := serial.DecodeJSONConfig(strings.NewReader(`{"outbounds":[` + raw + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		if err := checkWorkerInput(config); (err == nil) != valid {
			t.Fatal("неверное решение до сборки", raw, err)
		}
		if !checkBuilt {
			return
		}
		built, err := config.Build()
		if err != nil {
			t.Fatal(err)
		}
		before := proto.Clone(built)
		bound, err := workerInstanceConfig(built)
		if !proto.Equal(before, built) {
			t.Fatal("изменён исходный профиль")
		}
		if valid {
			if err != nil || bound == nil || proto.Equal(bound, built) {
				t.Fatal("нет явной привязки", err)
			}
		} else if bound != nil || !errors.Is(err, errWorkerInstance) {
			t.Fatal("подменён посторонний выход", raw)
		}
	}
	good := string(fixture.Placeholder)
	check(good, true, true)
	check(good+","+good, false, true)
	for _, raw := range fixture.Rejected {
		check(string(raw), false, true)
	}
	for _, raw := range fixture.BeforeBuild {
		check(string(raw), false, false)
	}
}
