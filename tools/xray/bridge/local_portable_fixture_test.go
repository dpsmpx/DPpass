//go:build linux && (!localdpi_native || !cgo)

package bridge

import (
    "path/filepath"
    "testing"
    "time"

    "github.com/dpsmpx/dppass/tools/xray/zapret2"
)

func TestLocalPortableHTTPFixtureDoesNotFallbackFromSelectedPlanner(t *testing.T) {
    prev:=zapret2.PlannerSocket()
    if err:=zapret2.SetPlannerSocket(filepath.Join(t.TempDir(),"missing.sock"));err!=nil {t.Fatal(err)}
    t.Cleanup(func(){_ = zapret2.SetPlannerSocket(prev)})
    for _,method:=range []string{"http-hostcase","http-host-combined"} {
        if r:=ProbeZapret2HTTPS(method,"local_http_hostcase",5*time.Second);r.Outcome=="local_http_verified" {
            t.Fatal("portable build bypassed unavailable selected daemon",method)
        }
    }
}
