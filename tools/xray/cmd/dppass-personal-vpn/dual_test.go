//go:build linux

package main

import (
    "bytes"
    "context"
    "encoding/base64"
    "encoding/binary"
    "encoding/json"
    "fmt"
    "net"
    "net/netip"
    "testing"
    "time"

    "golang.zx2c4.com/wireguard/conn"
    "golang.zx2c4.com/wireguard/device"
    "golang.zx2c4.com/wireguard/tun/netstack"
)

// One protected Xray listener, one client device and one key pair. The
// fixed-peer local bridge simulates the server-side relay UDP handoff;
// it is not the HTTPS transport (covered by separate native fixtures).
func TestDualIngressRoaming(t *testing.T) {
    host:=netip.MustParseAddr("127.0.0.2")
    probe,err:=net.ListenUDP("udp4",net.UDPAddrFromAddrPort(netip.AddrPortFrom(host,0)))
    if err!=nil {t.Fatal(err)}
    port:=probe.LocalAddr().(*net.UDPAddr).Port
    _=probe.Close()
    echo:=bind(t,0)
    defer echo.Close()
    go func(){
        b:=make([]byte,2048)
        for {
            n,a,e:=echo.ReadFromUDP(b)
            if e!=nil{return}
            _,_=echo.WriteToUDP(b[:n],a)
        }
    }()
    serverPrivate,serverPublic:=keyPair(t)
    clientPrivate,clientPublic:=keyPair(t)
    d:=doc(t,port)
    d.Inbounds[0].Settings.SecretKey=serverPrivate
    d.Inbounds[0].Settings.Peers[0].PublicKey=clientPublic
    targetPort:=uint16(echo.LocalAddr().(*net.UDPAddr).Port)
    s:=protectedSupervisor(t,int(targetPort))
    b,_:=json.Marshal(egressDocument{Version:4,Lab:payload(t,d),Targets:[]target{{IP:"192.0.2.10",Port:targetPort,Network:"udp"}},ListenIPv4:host.String()})
    if err:=s.StartProtected(context.Background(),b,func(int)bool{return true});err!=nil{t.Fatal(err)}
    // Ensure the worker did not acquire a wildcard or duplicate inbound.
    other:=bind(t,port)
    _=other.Close()
    private,_:=base64.StdEncoding.DecodeString(clientPrivate)
    public,_:=base64.StdEncoding.DecodeString(serverPublic)
    defer clear(private)
    tun,n,err:=netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.214.128.2")},nil,1420)
    if err!=nil{t.Fatal(err)}
    dev:=device.NewDevice(tun,conn.NewDefaultBind(),device.NewLogger(device.LogLevelSilent,""))
    defer dev.Close()
    direct:=netip.AddrPortFrom(host,uint16(port))
    if err:=dev.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\nendpoint=%s\nallowed_ip=0.0.0.0/0\n",private,public,direct));err!=nil{t.Fatal(err)}
    if err:=dev.Up();err!=nil{t.Fatal(err)}
    target:=netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"),targetPort)
    check:=func(label,phase string){
        t.Helper()
        want:=[]byte(label)
        started:=time.Now()
        if !bytes.Equal(exchangeUDP(t,n,target,want),want){t.Fatal("wrong payload",label)}
        t.Logf("DUAL_UDP_METRIC phase=%s elapsed_ms=%d",phase,time.Since(started).Milliseconds())
    }
    check("direct before relay","direct_initial")
    before,err:=s.Snapshot(context.Background())
    if err!=nil || len(before)!=19 || binary.BigEndian.Uint64(before[3:11])==0 {t.Fatal("missing initial traffic",err)}

    // Client-side bridge endpoint and server-side local-to-self socket.
    // Forward only one fixed native worker, never an arbitrary destination.
    front:=bind(t,0)
    defer front.Close()
    back,err:=net.DialUDP("udp4",net.UDPAddrFromAddrPort(netip.AddrPortFrom(host,0)),net.UDPAddrFromAddrPort(direct))
    if err!=nil{t.Fatal(err)}
    defer back.Close()
    // Learn the client port from the trusted fixture's device, not from
    // untrusted received packets. WireGuard chooses this port on Up.
    status,err:=dev.IpcGet()
    if err!=nil{t.Fatal(err)}
    var clientPort uint16
    for _,line:=range bytes.Split([]byte(status),[]byte("\n")){
        if bytes.HasPrefix(line,[]byte("listen_port=")){
            var v int
            if _,e:=fmt.Sscanf(string(line),"listen_port=%d",&v);e==nil && v>0 && v<=65535{clientPort=uint16(v)}
        }
    }
    if clientPort==0 {t.Fatal("native source port missing")}
    clientAddr:=netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"),clientPort)
    go func(){
        buf:=make([]byte,2049)
        for {
            size,from,e:=front.ReadFromUDPAddrPort(buf)
            if e!=nil{return}
            if from==clientAddr && size>=32 && size<=2048 {
                if _,e=back.Write(buf[:size]);e!=nil{return}
            }
        }
    }()
    go func(){
        buf:=make([]byte,2049)
        for {
            size,e:=back.Read(buf)
            if e!=nil{return}
            if size>=32 && size<=2048 {
                if _,e=front.WriteToUDPAddrPort(buf[:size],clientAddr);e!=nil{return}
            }
        }
    }()
    relayEndpoint:=front.LocalAddr().(*net.UDPAddr).AddrPort()
    if err:=dev.IpcSet(fmt.Sprintf("public_key=%x\nendpoint=%s\n",public,relayEndpoint));err!=nil{t.Fatal(err)}
    check("same peer through relay handoff","local_bridge")
    // Close the handoff so no delayed relayed traffic can move the endpoint
    // back after returning to DIRECT.
    _=front.Close()
    _=back.Close()
    if err:=dev.IpcSet(fmt.Sprintf("public_key=%x\nendpoint=%s\n",public,direct));err!=nil{t.Fatal(err)}
    check("same peer direct again","direct_return")
    after,err:=s.Snapshot(context.Background())
    if err!=nil || len(after)!=19 || binary.BigEndian.Uint64(after[3:11])<=binary.BigEndian.Uint64(before[3:11]) {
        t.Fatal("worker counters did not survive route changes",err)
    }
    ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
    defer cancel()
    if err:=s.Stop(ctx);err!=nil{t.Fatal(err)}
    rebound,err:=net.ListenUDP("udp4",net.UDPAddrFromAddrPort(direct))
    if err!=nil{t.Fatal(err)}
    _=rebound.Close()
}
