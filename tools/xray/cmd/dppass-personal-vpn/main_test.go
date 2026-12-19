//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
)

func keyPair(t *testing.T) (string,string) {
	t.Helper()
	k,err:=ecdh.X25519().GenerateKey(rand.Reader)
	if err!=nil { t.Fatal(err) }
	return base64.StdEncoding.EncodeToString(k.Bytes()),base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

func doc(t *testing.T,port int) labDocument {
	t.Helper()
	secret,_:=keyPair(t)
	_,peer:=keyPair(t)
	return labDocument{
		Log:labLog{Level:"none"},
		Inbounds:[]labInbound{{Tag:"personal-vpn-lab",Listen:"127.0.0.1",Port:port,Protocol:"wireguard",
			Settings:labSettings{SecretKey:secret,Address:[]string{"10.214.128.1"},MTU:1420,NoKernelTun:true,
				Peers:[]labPeer{{PublicKey:peer,AllowedIPs:[]string{"10.214.128.2/32"},Email:"peer-2"}}}}},
		Outbounds:[]labOutbound{{Tag:"block",Protocol:"blackhole"}},
	}
}

func payload(t *testing.T,d labDocument) []byte {
	t.Helper()
	b,err:=json.Marshal(d)
	if err!=nil { t.Fatal("fixture encoding failed") }
	return b
}

func TestLabCompilerRejectsUnsafeConfig(t *testing.T) {
	tests:=map[string]func(*labDocument){
		"external bind":func(d *labDocument){d.Inbounds[0].Listen="0.0.0.0"},
		"freedom":func(d *labDocument){d.Outbounds[0].Protocol="freedom"},
		"no peers":func(d *labDocument){d.Inbounds[0].Settings.Peers=nil},
		"kernel tun":func(d *labDocument){d.Inbounds[0].Settings.NoKernelTun=false},
		"all routes":func(d *labDocument){d.Inbounds[0].Settings.Peers[0].AllowedIPs=[]string{"0.0.0.0/0"}},
		"duplicate":func(d *labDocument){s:=&d.Inbounds[0].Settings;s.Peers=append(s.Peers,s.Peers[0])},
		"bad key":func(d *labDocument){d.Inbounds[0].Settings.Peers[0].PublicKey="invalid"},
		"bad port":func(d *labDocument){d.Inbounds[0].Port=53},
	}
	valid:=payload(t,doc(t,51820))
	if _,err:=compileLab(valid);err!=nil {t.Fatal("valid fixture refused")}
	for name,mutate:=range tests {
		t.Run(name,func(t *testing.T){d:=doc(t,51820);mutate(&d);if _,err:=compileLab(payload(t,d));!errors.Is(err,errLab){t.Fatal("unsafe config accepted")}})
	}
	for _,b:=range [][]byte{
		append([]byte(`{"routing":{},`),valid[1:]...),
		append(append([]byte(nil),valid...),[]byte("{}")...),
		bytes.Repeat([]byte(" "),maxLabConfig+1),
	} {
		if _,err:=compileLab(b);!errors.Is(err,errLab){t.Fatal("unknown or oversized input accepted")}
	}
}

// Actual worker code executes in an independent test binary process, with
// the same empty environment/private stdin+stdout as the future launcher.
func TestWorkerChild(t *testing.T) {
	for _,a:=range os.Args {
		if a=="--personal-vpn-lab-child" {
			if err:=run(os.Stdin,os.Stdout);err!=nil {os.Exit(1)}
			os.Exit(0)
		}
	}
}

func supervisor(t *testing.T) *workerproc.Supervisor {
	t.Helper()
	exe,err:=os.Executable()
	if err!=nil {t.Fatal(err)}
	s,err:=workerproc.New(exe,[]string{"-test.run=^TestWorkerChild$","--","--personal-vpn-lab-child"})
	if err!=nil {t.Fatal(err)}
	t.Cleanup(func(){if err:=s.Stop(context.Background());err!=nil {t.Error(err)}})
	return s
}

func bind(t *testing.T,port int) *net.UDPConn {
	t.Helper()
	c,err:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1),Port:port})
	if err!=nil {t.Fatal(err)}
	return c
}

func TestWorkerStartStopAndOccupiedPort(t *testing.T) {
	occupied:=bind(t,0)
	defer occupied.Close()
	port:=occupied.LocalAddr().(*net.UDPAddr).Port
	d:=doc(t,port)
	b:=payload(t,d)
	defer clear(b)
	s:=supervisor(t)
	ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second)
	defer cancel()
	if err:=s.StartConfigured(ctx,b);err==nil || s.Running(){t.Fatal("occupied port reported ready")}
	if err:=s.Stop(ctx);err!=nil {t.Fatal("failed generation not retired",err)}
	if err:=occupied.Close();err!=nil {t.Fatal(err)}
	for i:=0;i<2;i++{
		if err:=s.StartConfigured(ctx,b);err!=nil {t.Fatal("start failed",err)}
		if !s.Running(){t.Fatal("missing readiness")}
		if err:=s.StartConfigured(ctx,b);!errors.Is(err,workerproc.ErrBusy){t.Fatal("duplicate start accepted")}
		if err:=s.Stop(ctx);err!=nil || s.Running(){t.Fatal("stop not confirmed",err)}
		check:=bind(t,port)
		_ = check.Close()
	}
}

func TestWorkerInvalidConfigDoesNotAcquirePort(t *testing.T) {
	c:=bind(t,0)
	port:=c.LocalAddr().(*net.UDPAddr).Port
	_ = c.Close()
	s:=supervisor(t)
	d:=doc(t,port)
	d.Outbounds[0].Protocol="freedom"
	if err:=s.StartConfigured(context.Background(),payload(t,d));err==nil || s.Running(){t.Fatal("unsafe worker started")}
	if err:=s.Stop(context.Background());err!=nil {t.Fatal(err)}
	check:=bind(t,port)
	_ = check.Close()
}
