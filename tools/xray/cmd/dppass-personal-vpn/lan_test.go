//go:build linux

package main

import (
	"context"
	"bytes"
	"encoding/json"
	"net"
	"net/netip"
	"testing"
)

func TestLanIngressContract(t *testing.T) {
	d:=doc(t,51820)
	targets:=[]target{{IP:"8.8.8.8",Port:53,Network:"udp",DNS:true}}
	for _,ip:=range []string{"","0.0.0.0","127.0.0.1","127.0.0.2","8.8.8.8","169.254.1.1","10.214.128.2","::1","192.168.01.1"}{
		b,_:=json.Marshal(egressDocument{Version:2,Lab:payload(t,d),Targets:targets,ListenIPv4:ip})
		if _,_,err:=compileEgress(b,false);err==nil{t.Fatalf("invalid LAN listener accepted: %s",ip)}
	}
	for _,ip:=range []string{"192.168.1.12","10.2.3.4","172.16.0.5"}{
		b,_:=json.Marshal(egressDocument{Version:2,Lab:payload(t,d),Targets:targets,ListenIPv4:ip})
		out,_,err:=compileEgress(b,false)
		if err!=nil{t.Fatal(err)}
		var root struct{Inbounds []labInbound `json:"inbounds"`}
		if json.Unmarshal(out,&root)!=nil || root.Inbounds[0].Listen!=ip{t.Fatal("exact LAN listener lost")}
	}
	b,_:=json.Marshal(egressDocument{Version:1,Lab:payload(t,d),Targets:targets,ListenIPv4:"192.168.1.12"})
	if _,_,err:=compileEgress(b,false);err==nil{t.Fatal("legacy version accepted LAN")}
}

// Real bind/retirement on a distinct loopback address, only via fixture
// path. No external interface or public service is exposed by CI.
func TestLanFixtureExactBind(t *testing.T){
	c,err:=net.ListenUDP("udp4",net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.2:0")))
	if err!=nil{t.Fatal(err)}
	port:=c.LocalAddr().(*net.UDPAddr).Port
	_ = c.Close()
	udp:=bind(t,0)
	defer udp.Close()
	go func(){
		b:=make([]byte,1500)
		for{
			n,a,e:=udp.ReadFromUDP(b)
			if e!=nil{return}
			_,_=udp.WriteToUDP(b[:n],a)
		}
	}()
	serverPrivate,serverPublic:=keyPair(t)
	clientPrivate,clientPublic:=keyPair(t)
	d:=doc(t,port)
	d.Inbounds[0].Settings.SecretKey=serverPrivate
	d.Inbounds[0].Settings.Peers[0].PublicKey=clientPublic
	targetPort:=uint16(udp.LocalAddr().(*net.UDPAddr).Port)
	s:=protectedSupervisor(t,port)
	b,_:=json.Marshal(egressDocument{Version:2,Lab:payload(t,d),Targets:[]target{{IP:"192.0.2.10",Port:targetPort,Network:"udp"}},ListenIPv4:"127.0.0.2"})
	if err:=s.StartProtected(context.Background(),b,func(int)bool{return true});err!=nil{t.Fatal(err)}
	other:=bind(t,port)
	_ = other.Close()
	client:=fixtureClientAt(t,clientPrivate,serverPublic,port,2,"127.0.0.2")
	want:=[]byte("exact ingress fixture")
	if !bytes.Equal(exchangeUDP(t,client,netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"),targetPort),want),want){t.Fatal("LAN fixture exchange failed")}
	
	if err:=s.Stop(context.Background());err!=nil{t.Fatal(err)}
	rebound,err:=net.ListenUDP("udp4",net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"),uint16(port))))
	if err!=nil{t.Fatal(err)}
	_ = rebound.Close()
}

func TestRelayOnlyIngressContract(t *testing.T) {
    d:=doc(t,51820)
    targets:=[]target{{IP:"8.8.8.8",Port:53,Network:"udp",DNS:true}}
    b,_:=json.Marshal(egressDocument{Version:3,Lab:payload(t,d),Targets:targets})
    out,_,err:=compileEgress(b,false)
    if err!=nil {t.Fatal(err)}
    var root struct{Inbounds []labInbound `json:"inbounds"`}
    if json.Unmarshal(out,&root)!=nil || len(root.Inbounds)!=1 ||
        root.Inbounds[0].Listen!="127.0.0.1" || len(root.Inbounds[0].Settings.Peers)!=1 {
        t.Fatal("relay listener is not single-peer loopback")
    }
    b,_=json.Marshal(egressDocument{Version:3,Lab:payload(t,d),Targets:targets,ListenIPv4:"192.168.1.12"})
    if _,_,err:=compileEgress(b,false);err==nil{t.Fatal("relay accepted LAN listener")}
    _,other:=keyPair(t)
    d.Inbounds[0].Settings.Peers=append(d.Inbounds[0].Settings.Peers,labPeer{PublicKey:other,AllowedIPs:[]string{"10.214.128.3/32"},Email:"peer-3"})
    b,_=json.Marshal(egressDocument{Version:3,Lab:payload(t,d),Targets:targets})
    if _,_,err:=compileEgress(b,false);err==nil{t.Fatal("relay accepted multiple peers")}
}


func TestDualIngressContract(t *testing.T) {
    d:=doc(t,51820)
    targets:=[]target{{IP:"8.8.8.8",Port:53,Network:"udp",DNS:true}}
    b,_:=json.Marshal(egressDocument{Version:4,Lab:payload(t,d),Targets:targets,ListenIPv4:"192.168.1.12"})
    out,policy,err:=compileEgress(b,false)
    if err!=nil || len(policy)!=1 {t.Fatal("dual ingress contract refused",err)}
    var root struct{Inbounds []labInbound `json:"inbounds"`}
    if json.Unmarshal(out,&root)!=nil || len(root.Inbounds)!=1 ||
        root.Inbounds[0].Listen!="192.168.1.12" || len(root.Inbounds[0].Settings.Peers)!=1 {
        t.Fatal("dual ingress must retain one exact listener and peer")
    }
    for _,ip:=range []string{"","0.0.0.0","127.0.0.1","8.8.8.8","10.214.128.2"} {
        b,_=json.Marshal(egressDocument{Version:4,Lab:payload(t,d),Targets:targets,ListenIPv4:ip})
        if _,_,err:=compileEgress(b,false);err==nil{t.Fatal("invalid dual address")}
    }
    _,other:=keyPair(t)
    d.Inbounds[0].Settings.Peers=append(d.Inbounds[0].Settings.Peers,labPeer{PublicKey:other,AllowedIPs:[]string{"10.214.128.3/32"},Email:"peer-3"})
    b,_=json.Marshal(egressDocument{Version:4,Lab:payload(t,d),Targets:targets,ListenIPv4:"192.168.1.12"})
    if _,_,err:=compileEgress(b,false);err==nil{t.Fatal("dual ingress accepted multiple peers")}
}
