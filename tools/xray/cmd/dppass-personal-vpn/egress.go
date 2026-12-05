//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
	xnet "github.com/xtls/xray-core/common/net"
	_ "github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport/internet"
)

// D-159: host-only, explicit and bounded egress. Never a system route or
// a public listener. The platform callback must protect AND select an
// appropriate network before returning true. Android is not wired yet.
const maxTargets = 32
const maxActiveSockets = 64
var errEgress = errors.New("personal VPN: egress denied")

type target struct {
	IP string `json:"ip"`
	Port uint16 `json:"port"`
	Network string `json:"network"`
	DNS bool `json:"dns"`
}
type egressDocument struct {
	Version int `json:"version"`
	Lab json.RawMessage `json:"lab"`
	Targets []target `json:"targets"`
}
type routeKey struct {
	Addr netip.AddrPort
	Network string
}

var deniedIPv4 = func() []netip.Prefix {
	cidrs:=[]string{
		"0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8",
		"169.254.0.0/16","172.16.0.0/12","192.0.0.0/24","192.0.2.0/24",
		"192.88.99.0/24","192.168.0.0/16","198.18.0.0/15","198.51.100.0/24",
		"203.0.113.0/24","224.0.0.0/4","240.0.0.0/4",
	}
	out:=make([]netip.Prefix,0,len(cidrs))
	for _,c:=range cidrs { out=append(out,netip.MustParsePrefix(c)) }
	return out
}()

func publicIPv4(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() { return false }
	for _,p:=range deniedIPv4 { if p.Contains(ip) { return false } }
	return true
}

// fixture is true only inside the test executable. No production argv or
// configuration field can enable it.
func makePolicy(targets []target,fixture bool) (map[routeKey]bool,error) {
	if len(targets)==0 || len(targets)>maxTargets { return nil,errEgress }
	out:=make(map[routeKey]bool,len(targets))
	for _,t:=range targets {
		ip,err:=netip.ParseAddr(t.IP)
		if err!=nil || ip.String()!=t.IP || t.Port==0 ||
			(t.Network!="tcp" && t.Network!="udp") || t.DNS!=(t.Port==53) { return nil,errEgress }
		if fixture {
			if !netip.MustParsePrefix("192.0.2.0/24").Contains(ip) { return nil,errEgress }
		} else if !publicIPv4(ip) { return nil,errEgress }
		k:=routeKey{netip.AddrPortFrom(ip,t.Port),t.Network}
		if out[k] { return nil,errEgress }
		out[k]=true
	}
	return out,nil
}

// Compile validated lab document into exact destination rules; default
// blackhole stays first. A second independent check happens at socket open.
func compileEgress(raw []byte,fixture bool) ([]byte,map[routeKey]bool,error) {
	if len(raw)==0 || len(raw)>maxLabConfig { return nil,nil,errEgress }
	dec:=json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var d egressDocument
	if dec.Decode(&d)!=nil || dec.Decode(new(any))!=io.EOF || d.Version!=1 { return nil,nil,errEgress }
	lab,err:=compileLab(d.Lab)
	if err!=nil { return nil,nil,err }
	defer clear(lab)
	policy,err:=makePolicy(d.Targets,fixture)
	if err!=nil { return nil,nil,err }
	var root map[string]any
	if json.Unmarshal(lab,&root)!=nil { return nil,nil,errEgress }
	routes:=make([]any,0,len(d.Targets))
	rules:=make([]any,0,len(d.Targets)+1)
	for _,t:=range d.Targets {
		ip:=t.IP+"/32"
		port:=strconv.Itoa(int(t.Port))
		routes=append(routes,map[string]any{"type":"field","inboundTag":[]string{"personal-vpn-lab"},"ip":[]string{ip},"port":port,"network":t.Network,"outboundTag":"protected"})
		rules=append(rules,map[string]any{"action":"allow","ip":[]string{ip},"port":port,"network":t.Network})
	}
	rules=append(rules,map[string]any{"action":"block"})
	root["routing"]=map[string]any{"domainStrategy":"AsIs","rules":routes}
	root["outbounds"]=[]any{
		map[string]any{"tag":"block","protocol":"blackhole"},
		map[string]any{"tag":"protected","protocol":"freedom","settings":map[string]any{"finalRules":rules}},
	}
	payload,err:=json.Marshal(root)
	if err!=nil { return nil,nil,errEgress }
	return payload,policy,nil
}

type limitedConn struct {
	net.Conn
	once sync.Once
	release func()
}
func (c *limitedConn) Close() error {
	err:=c.Conn.Close()
	c.once.Do(c.release)
	return err
}

type egressDialer struct {
	policy map[routeKey]bool
	protect func(int)error
	slots chan struct{}
	// Mapping only from test binary code. Real worker never remaps IPs.
	fixtureMap func(routeKey)netip.AddrPort
}

func (d *egressDialer) DestIpAddress() xnet.IP { return nil }

func (d *egressDialer) Dial(ctx context.Context,src xnet.Address,dest xnet.Destination,_ *internet.SocketConfig)(xnet.Conn,error) {
	if ctx.Err()!=nil || d.protect==nil || dest.Address==nil || !dest.Address.Family().IsIP() { return nil,errEgress }
	if src!=nil && src!=xnet.AnyIP && src!=xnet.AnyIPv6 { return nil,errEgress }
	ip,ok:=netip.AddrFromSlice(dest.Address.IP())
	if !ok { return nil,errEgress }
	ip=ip.Unmap()
	k:=routeKey{netip.AddrPortFrom(ip,uint16(dest.Port)),dest.Network.SystemString()}
	if !d.policy[k] { return nil,errEgress }
	addr:=k.Addr
	if d.fixtureMap!=nil {
		addr=d.fixtureMap(k)
		if !addr.IsValid() || addr.Addr()!=netip.MustParseAddr("127.0.0.1") { return nil,errEgress }
	}
	select {
	case d.slots<-struct{}{}:
	default: return nil,errEgress
	}
	release:=func(){<-d.slots}
	dialer:=net.Dialer{Timeout:5*time.Second,Control:func(_ string,_ string,raw syscall.RawConn)error {
		denied:=errEgress
		if err:=raw.Control(func(fd uintptr){if d.protect(int(fd))==nil {denied=nil}});err!=nil {return errEgress}
		return denied
	}}
	// Connected UDP prevents the freedom handler from sending arbitrary
	// datagram destinations through a previously approved socket.
	c,err:=dialer.DialContext(ctx,k.Network+"4",addr.String())
	if err!=nil { release();return nil,errEgress }
	return &limitedConn{Conn:c,release:release},nil
}

type protectedCore struct {
	io.Closer
	protector *workerproc.ProtectionClient
}
func (c *protectedCore) Close()error {
	err:=c.Closer.Close()
	c.protector.Close()
	return err
}

// Only the dedicated process calls UseAlternativeSystemDialer, once,
// before core.New. The normal shared Xray never installs this dialer.
func runProtected(in io.Reader,out io.Writer,fixture bool,remap func(routeKey)netip.AddrPort)error {
	fd:=os.NewFile(uintptr(workerproc.ProtectionFD),"personal-vpn-protection")
	if fd==nil { return errEgress }
	protector,err:=workerproc.NewProtectionClient(fd)
	_ = fd.Close()
	if err!=nil { return errEgress }
	defer protector.Close()
	return workerproc.ServeConfigured(in,out,func(raw []byte)(io.Closer,error){
		payload,policy,err:=compileEgress(raw,fixture)
		if err!=nil { return nil,err }
		defer clear(payload)
		d:=&egressDialer{policy:policy,protect:protector.Protect,slots:make(chan struct{},maxActiveSockets),fixtureMap:remap}
		internet.UseAlternativeSystemDialer(d)
		instance,err:=startCore(payload)
		if err!=nil { return nil,err }
		return &protectedCore{Closer:instance,protector:protector},nil
	})
}
