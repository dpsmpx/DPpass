//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"os"
	"net"
	"path/filepath"
	"testing"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
)

// CI supplies the actual independently built executable; no test-only
// arguments, fake hello or fixture egress in this path.
func TestVerifiedPersonalVpnExecutable(t *testing.T) {
	source:=os.Getenv("DPPASS_PERSONAL_VPN_BINARY")
	if source=="" {t.Skip("standalone binary not supplied")}
	data,err:=os.ReadFile(source)
	if err!=nil {t.Fatal(err)}
	digest:=sha256.Sum256(data)
	path:=filepath.Join(t.TempDir(),"worker")
	if err:=os.WriteFile(path,data,0555);err!=nil {t.Fatal(err)}
	bound:=bind(t,0)
	port:=bound.LocalAddr().(*net.UDPAddr).Port
	_ = bound.Close()
	d:=doc(t,port)
	config:=egressPayload(t,d,[]target{{IP:"8.8.8.8",Port:53,Network:"udp",DNS:true}})
	defer clear(config)
	s,err:=workerproc.NewVerifiedPersonalVpnSupervisor(path,digest[:])
	if err!=nil {t.Fatal(err)}
	t.Cleanup(func(){if err:=s.Stop(context.Background());err!=nil{t.Error(err)}})
	// No network request is made. Readiness means only local process startup.
	if err:=s.StartProtected(context.Background(),config,func(int)bool{return false});err!=nil {t.Fatal(err)}
	if !s.Running(){t.Fatal("worker not ready")}
	if err:=s.Stop(context.Background());err!=nil{t.Fatal(err)}
	rebound:=bind(t,port);_ = rebound.Close()
	if err:=os.Chmod(path,0755);err!=nil{t.Fatal(err)}
	if err:=s.StartProtected(context.Background(),config,func(int)bool{return false});err==nil{t.Fatal("writable executable accepted")}
	if err:=os.Chmod(path,0555);err!=nil{t.Fatal(err)}
	wrong:=digest;wrong[0]^=1
	bad,err:=workerproc.NewVerifiedPersonalVpnSupervisor(path,wrong[:])
	if err!=nil{t.Fatal(err)}
	if err:=bad.StartProtected(context.Background(),config,func(int)bool{return false});err==nil{t.Fatal("digest mismatch accepted")}
	if err:=bad.Stop(context.Background());err!=nil{t.Fatal(err)}
}
