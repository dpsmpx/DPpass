//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	xnet "github.com/xtls/xray-core/common/net"
)

func TestEgressPolicy(t *testing.T) {
	for _,ip:=range []string{"0.1.2.3","10.214.128.3","100.64.1.2","127.0.0.1","169.254.169.254","172.16.1.1","192.168.1.1","192.0.2.10","198.18.0.1","224.0.0.1","240.0.0.1","::1","::ffff:8.8.8.8"} {
		if _,err:=makePolicy([]target{{IP:ip,Port:443,Network:"tcp"}},false);err==nil { t.Fatalf("forbidden target accepted: %s",ip) }
	}
	valid:=target{IP:"8.8.8.8",Port:53,Network:"udp",DNS:true}
	if _,err:=makePolicy([]target{valid},false);err!=nil {t.Fatal(err)}
	for _,ts:=range [][]target{nil,{valid,valid},{{IP:"8.8.8.8",Port:53,Network:"udp"}},{{IP:"8.8.8.8",Port:443,Network:"tcp",DNS:true}},{{IP:"example.test",Port:443,Network:"tcp"}},{{IP:"8.8.8.8",Port:0,Network:"udp"}}} {
		if _,err:=makePolicy(ts,false);err==nil {t.Fatal("invalid policy accepted")}
	}
}

func TestDialerRejectsBeforeOpeningAndLimitsSockets(t *testing.T) {
	policy,err:=makePolicy([]target{{IP:"192.0.2.10",Port:12345,Network:"tcp"}},true)
	if err!=nil {t.Fatal(err)}
	var called atomic.Int32
	d:=&egressDialer{policy:policy,protect:func(int)error{called.Add(1);return errEgress},slots:make(chan struct{},1)}
	for _,dest:=range []xnet.Destination{xnet.TCPDestination(xnet.ParseAddress("10.214.128.3"),12345),xnet.UDPDestination(xnet.ParseAddress("192.0.2.10"),12345),xnet.TCPDestination(xnet.ParseAddress("example.test"),12345)} {
		if c,err:=d.Dial(context.Background(),nil,dest,nil);err==nil {c.Close();t.Fatal("unauthorized destination dialed")}
	}
	d.slots<-struct{}{}
	if _,err:=d.Dial(context.Background(),nil,xnet.TCPDestination(xnet.ParseAddress("192.0.2.10"),12345),nil);err==nil {t.Fatal("capacity not enforced")}
	<-d.slots
	if called.Load()!=0 {t.Fatal("denied requests invoked protector")}
}

func TestProtectedWorkerChild(t *testing.T) {
	for i,a:=range os.Args {
		if a=="--protected-fixture" && i+1<len(os.Args) {
			port,err:=strconv.ParseUint(os.Args[i+1],10,16)
			if err!=nil || port==0 {os.Exit(2)}
			remap:=func(k routeKey)netip.AddrPort {
				p:=k.Addr.Port()
				if p==53 {p=uint16(port)}
				return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"),p)
			}
			if err:=runProtected(os.Stdin,os.Stdout,true,remap);err!=nil {os.Exit(1)}
			os.Exit(0)
		}
	}
}

func protectedSupervisor(t *testing.T,dnsPort int)*workerproc.Supervisor {
	t.Helper()
	exe,err:=os.Executable()
	if err!=nil {t.Fatal(err)}
	s,err:=workerproc.New(exe,[]string{"-test.run=^TestProtectedWorkerChild$","--","--protected-fixture",strconv.Itoa(dnsPort)})
	if err!=nil {t.Fatal(err)}
	t.Cleanup(func(){if err:=s.Stop(context.Background());err!=nil{t.Error(err)}})
	return s
}

func egressPayload(t *testing.T,d labDocument,targets []target)[]byte {
	t.Helper()
	b,err:=json.Marshal(egressDocument{Version:1,Lab:payload(t,d),Targets:targets})
	if err!=nil {t.Fatal(err)}
	return b
}

func fixtureClient(t *testing.T,private,server string,port,slot int)*netstack.Net {
	t.Helper()
	return fixtureClientAt(t,private,server,port,slot,"127.0.0.1")
}
func fixtureClientAt(t *testing.T,private,server string,port,slot int,host string)*netstack.Net {
	t.Helper()
	priv,err:=base64.StdEncoding.DecodeString(private)
	if err!=nil {t.Fatal(err)}
	pub,err:=base64.StdEncoding.DecodeString(server)
	if err!=nil {t.Fatal(err)}
	tun,n,err:=netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(fmt.Sprintf("10.214.128.%d",slot))},nil,1420)
	if err!=nil {t.Fatal(err)}
	dev:=device.NewDevice(tun,conn.NewDefaultBind(),device.NewLogger(device.LogLevelSilent,""))
	t.Cleanup(dev.Close)
	if err:=dev.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\nendpoint=%s:%d\nallowed_ip=0.0.0.0/0\n",priv,pub,host,port));err!=nil {t.Fatal("client config")}
	clear(priv)
	if err:=dev.Up();err!=nil {t.Fatal("client start")}
	return n
}

func exchangeTCP(t *testing.T,n *netstack.Net,addr netip.AddrPort) {
	t.Helper()
	ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
	defer cancel()
	c,err:=n.DialContextTCPAddrPort(ctx,addr)
	if err!=nil {t.Fatal("TCP connect",err)}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5*time.Second))
	want:=[]byte("personal VPN protected TCP")
	if _,err:=c.Write(want);err!=nil {t.Fatal(err)}
	got:=make([]byte,len(want))
	if _,err:=io.ReadFull(c,got);err!=nil || !bytes.Equal(got,want){t.Fatal("TCP echo",err)}
}

func exchangeUDP(t *testing.T,n *netstack.Net,addr netip.AddrPort,want []byte)[]byte {
	t.Helper()
	c,err:=n.DialUDPAddrPort(netip.AddrPort{},addr)
	if err!=nil {t.Fatal(err)}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5*time.Second))
	if _,err:=c.Write(want);err!=nil {t.Fatal(err)}
	got:=make([]byte,1500)
	size,err:=c.Read(got)
	if err!=nil {t.Fatal("UDP reply",err)}
	return got[:size]
}

func noUDPReply(t *testing.T,n *netstack.Net,addr netip.AddrPort) {
	t.Helper()
	c,err:=n.DialUDPAddrPort(netip.AddrPort{},addr)
	if err!=nil {t.Fatal("could not construct test datagram socket",err)}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2*time.Second))
	if _,err:=c.Write([]byte("blocked-fixture"));err!=nil {t.Fatal("could not submit test datagram",err)}
	if _,err:=c.Read(make([]byte,1500));err==nil {t.Fatal("blocked datagram returned a reply")}
}

// Real authenticated WireGuard traffic across the isolated protected
// worker. All actual I/O remains on loopback in the test namespace.
func TestProtectedWorkerTrafficAndRevocation(t *testing.T) {
	tcp,err:=net.Listen("tcp4","127.0.0.1:0")
	if err!=nil {t.Fatal(err)}
	defer tcp.Close()
	go func(){for {c,e:=tcp.Accept();if e!=nil{return};go func(){defer c.Close();_ = c.SetDeadline(time.Now().Add(10*time.Second));_,_=io.Copy(c,c)}()}}()
	udp:=bind(t,0)
	defer udp.Close()
	var udpCount atomic.Int32
	go func(){b:=make([]byte,1500);for {n,a,e:=udp.ReadFromUDP(b);if e!=nil{return};udpCount.Add(1);_,_=udp.WriteToUDP(b[:n],a)}}()
	dns:=bind(t,0)
	defer dns.Close()
	go func(){
		b:=make([]byte,1500)
		for {
			n,a,e:=dns.ReadFromUDP(b);if e!=nil{return}
			var q dnsmessage.Message
			if q.Unpack(b[:n])!=nil || len(q.Questions)!=1 {continue}
			q.Header.Response=true
			q.Answers=[]dnsmessage.Resource{{Header:dnsmessage.ResourceHeader{Name:q.Questions[0].Name,Type:dnsmessage.TypeA,Class:dnsmessage.ClassINET,TTL:10},Body:&dnsmessage.AResource{A:[4]byte{192,0,2,99}}}}
			if reply,e:=q.Pack();e==nil{_,_=dns.WriteToUDP(reply,a)}
		}
	}()
	probe:=bind(t,0);port:=probe.LocalAddr().(*net.UDPAddr).Port;_ = probe.Close()
	tcpPort:=uint16(tcp.Addr().(*net.TCPAddr).Port)
	udpPort:=uint16(udp.LocalAddr().(*net.UDPAddr).Port)
	serverPriv,serverPub:=keyPair(t)
	clientPriv,clientPub:=keyPair(t)
	otherPriv,otherPub:=keyPair(t)
	d:=doc(t,port)
	d.Inbounds[0].Settings.SecretKey=serverPriv
	d.Inbounds[0].Settings.Peers[0].PublicKey=clientPub
	d.Inbounds[0].Settings.Peers=append(d.Inbounds[0].Settings.Peers,labPeer{PublicKey:otherPub,AllowedIPs:[]string{"10.214.128.3/32"},Email:"peer-3"})
	targets:=[]target{{IP:"192.0.2.10",Port:tcpPort,Network:"tcp"},{IP:"192.0.2.10",Port:udpPort,Network:"udp"},{IP:"192.0.2.53",Port:53,Network:"udp",DNS:true}}
	s:=protectedSupervisor(t,dns.LocalAddr().(*net.UDPAddr).Port)
	var protected atomic.Int32
	allow:=func(int)bool{protected.Add(1);return true}
	if err:=s.StartProtected(context.Background(),egressPayload(t,d,targets),allow);err!=nil {t.Fatal(err)}
	client:=fixtureClient(t,clientPriv,serverPub,port,2)
	other:=fixtureClient(t,otherPriv,serverPub,port,3)
	tcpAddr:=netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"),tcpPort)
	udpAddr:=netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"),udpPort)
	exchangeTCP(t,client,tcpAddr)
	want:=[]byte("protected UDP")
	if !bytes.Equal(exchangeUDP(t,client,udpAddr,want),want){t.Fatal("UDP mismatch")}
	if !bytes.Equal(exchangeUDP(t,other,udpAddr,want),want){t.Fatal("second client mismatch")}
	name,err:=dnsmessage.NewName("fixture.test.")
	if err!=nil {t.Fatal(err)}
	query:=dnsmessage.Message{Header:dnsmessage.Header{ID:42,RecursionDesired:true},Questions:[]dnsmessage.Question{{Name:name,Type:dnsmessage.TypeA,Class:dnsmessage.ClassINET}}}
	q,err:=query.Pack()
	if err!=nil {t.Fatal(err)}
	var response dnsmessage.Message
	if err:=response.Unpack(exchangeUDP(t,client,netip.MustParseAddrPort("192.0.2.53:53"),q));err!=nil || !response.Header.Response || response.Header.ID!=42 || len(response.Answers)!=1 {t.Fatal("DNS response invalid")}
	if protected.Load()<4 {t.Fatal("missing socket protection")}
	snapshot,err:=s.Snapshot(context.Background())
	if err!=nil || len(snapshot)!=36 || snapshot[0]!=1 || snapshot[1]!=2 {t.Fatal("invalid peer snapshot",err)}
	if snapshot[2]!=2 || binary.BigEndian.Uint64(snapshot[3:11])==0 || binary.BigEndian.Uint64(snapshot[11:19])==0 || snapshot[19]!=3 || binary.BigEndian.Uint64(snapshot[20:28])==0 || binary.BigEndian.Uint64(snapshot[28:36])==0 {t.Fatal("missing authenticated traffic counters")}
	before:=udpCount.Load()
	noUDPReply(t,client,netip.AddrPortFrom(netip.MustParseAddr("10.214.128.3"),udpPort))
	noUDPReply(t,client,netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"),udpPort))
	noUDPReply(t,client,netip.AddrPortFrom(netip.MustParseAddr("192.0.2.11"),udpPort))
	// Same server identity, different generation with client key removed.
	if err:=s.Stop(context.Background());err!=nil {t.Fatal(err)}
	d.Inbounds[0].Settings.Peers=d.Inbounds[0].Settings.Peers[1:]
	if err:=s.StartProtected(context.Background(),egressPayload(t,d,targets),allow);err!=nil {t.Fatal(err)}
	revoked:=fixtureClient(t,clientPriv,serverPub,port,2)
	noUDPReply(t,revoked,udpAddr)
	if udpCount.Load()!=before {t.Fatal("denied traffic reached fixture")}
	snapshot,err=s.Snapshot(context.Background())
	if err!=nil || len(snapshot)!=19 || snapshot[1]!=1 || snapshot[2]!=3 || binary.BigEndian.Uint64(snapshot[3:11])!=0 || binary.BigEndian.Uint64(snapshot[11:19])!=0 {t.Fatal("revoked slot or stale counters",err)}
	remaining:=fixtureClient(t,otherPriv,serverPub,port,3)
	if !bytes.Equal(exchangeUDP(t,remaining,udpAddr,want),want){t.Fatal("remaining client rejected")}
	if err:=s.Stop(context.Background());err!=nil {t.Fatal(err)}
	check:=bind(t,port);_ = check.Close()
}

func TestProtectedWorkerDenialHasNoFallback(t *testing.T) {
	udp:=bind(t,0);defer udp.Close()
	probe:=bind(t,0);port:=probe.LocalAddr().(*net.UDPAddr).Port;_ = probe.Close()
	serverPriv,serverPub:=keyPair(t)
	clientPriv,clientPub:=keyPair(t)
	d:=doc(t,port);d.Inbounds[0].Settings.SecretKey=serverPriv;d.Inbounds[0].Settings.Peers[0].PublicKey=clientPub
	targetPort:=uint16(udp.LocalAddr().(*net.UDPAddr).Port)
	s:=protectedSupervisor(t,int(targetPort))
	var calls atomic.Int32
	if err:=s.StartProtected(context.Background(),egressPayload(t,d,[]target{{IP:"192.0.2.10",Port:targetPort,Network:"udp"}}),func(int)bool{calls.Add(1);return false});err!=nil {t.Fatal(err)}
	client:=fixtureClient(t,clientPriv,serverPub,port,2)
	// Trigger actual protector refusal, then prove no datagram reached
	// the target and that the exact worker can be retired.
	noUDPReply(t,client,netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"),targetPort))
	if calls.Load()==0 {t.Fatal("no protection request observed")}
	_ = udp.SetReadDeadline(time.Now().Add(300*time.Millisecond))
	if _,_,err:=udp.ReadFromUDP(make([]byte,1500));err==nil {t.Fatal("unprotected datagram reached target")}
	if err:=s.Stop(context.Background());err!=nil {t.Fatal(err)}
	check:=bind(t,port);_ = check.Close()
}
