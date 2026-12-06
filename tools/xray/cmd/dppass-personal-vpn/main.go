//go:build linux

// Standalone laboratory worker (D-158). Never used by the shared Xray
// runtime. Configuration travels only through the inherited control pipes.
package main

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/dpsmpx/dppass/tools/xray/workerproc"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/policy"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/app/router"
	_ "github.com/xtls/xray-core/app/dns"
	_ "github.com/xtls/xray-core/app/stats"
	_ "github.com/xtls/xray-core/proxy/blackhole"
	_ "github.com/xtls/xray-core/proxy/wireguard"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/udp"
)

const maxLabConfig = 16384

var errLab = errors.New("personal VPN: laboratory configuration refused")

type labPeer struct {
	PublicKey string   `json:"publicKey"`
	AllowedIPs []string `json:"allowedIPs"`
	Email string `json:"email"`
}
type labSettings struct {
	SecretKey string `json:"secretKey"`
	Address []string `json:"address"`
	MTU int `json:"mtu"`
	NoKernelTun bool `json:"noKernelTun"`
	Peers []labPeer `json:"peers"`
}
type labInbound struct {
	Tag string `json:"tag"`
	Listen string `json:"listen"`
	Port int `json:"port"`
	Protocol string `json:"protocol"`
	Settings labSettings `json:"settings"`
}
type labOutbound struct {
	Tag string `json:"tag"`
	Protocol string `json:"protocol"`
}
type labLog struct {
	Level string `json:"loglevel"`
}
type labDocument struct {
	Log labLog `json:"log"`
	Inbounds []labInbound `json:"inbounds"`
	Outbounds []labOutbound `json:"outbounds"`
}

func canonicalKey(s string) ([]byte,error) {
	if len(s)!=44 { return nil,errLab }
	b,err:=base64.StdEncoding.Strict().DecodeString(s)
	if err!=nil || len(b)!=32 || base64.StdEncoding.EncodeToString(b)!=s || bytes.Equal(b,make([]byte,32)) {
		clear(b)
		return nil,errLab
	}
	return b,nil
}

// Re-encode validated typed fields; never pass user JSON directly to Xray.
// No arbitrary routes, freedom, DNS, geodata, env, masks or socket options.
func compileLab(raw []byte) ([]byte,error) {
	if len(raw)==0 || len(raw)>maxLabConfig { return nil,errLab }
	var d labDocument
	dec:=json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err:=dec.Decode(&d);err!=nil { return nil,errLab }
	if err:=dec.Decode(new(any));err!=io.EOF { return nil,errLab }
	if d.Log.Level!="none" || len(d.Inbounds)!=1 || len(d.Outbounds)!=1 ||
		d.Outbounds[0]!=(labOutbound{Tag:"block",Protocol:"blackhole"}) { return nil,errLab }
	in:=d.Inbounds[0]
	st:=in.Settings
	if in.Tag!="personal-vpn-lab" || in.Listen!="127.0.0.1" || in.Port<1024 || in.Port>65535 ||
		in.Protocol!="wireguard" || st.MTU!=1420 || !st.NoKernelTun ||
		len(st.Address)!=1 || st.Address[0]!="10.214.128.1" || len(st.Peers)<1 || len(st.Peers)>16 {
		return nil,errLab
	}
	secret,err:=canonicalKey(st.SecretKey)
	if err!=nil { return nil,errLab }
	defer clear(secret)
	private,err:=ecdh.X25519().NewPrivateKey(secret)
	if err!=nil { return nil,errLab }
	server:=base64.StdEncoding.EncodeToString(private.PublicKey().Bytes())
	seenKeys:=map[string]bool{}
	seenSlots:=map[int]bool{}
	for _,p:=range st.Peers {
		if p.PublicKey==server || seenKeys[p.PublicKey] || len(p.AllowedIPs)!=1 { return nil,errLab }
		public,err:=canonicalKey(p.PublicKey)
		if err!=nil { return nil,errLab }
		key,err:=ecdh.X25519().NewPublicKey(public)
		if err!=nil { return nil,errLab }
		shared,err:=private.ECDH(key)
		clear(shared)
		if err!=nil { return nil,errLab }
		slot:=0
		for i:=2;i<=17;i++ {
			if p.Email==fmt.Sprintf("peer-%d",i) && p.AllowedIPs[0]==fmt.Sprintf("10.214.128.%d/32",i) { slot=i;break }
		}
		if slot==0 || seenSlots[slot] { return nil,errLab }
		seenSlots[slot]=true
		seenKeys[p.PublicKey]=true
	}
	return json.Marshal(d)
}

func startLab(raw []byte) (io.Closer,error) {
	payload,err:=compileLab(raw)
	if err!=nil { return nil,err }
	defer clear(payload)
	return startCore(payload)
}

func startCore(payload []byte) (*core.Instance,error) {
	jc,err:=serial.DecodeJSONConfig(bytes.NewReader(payload))
	if err!=nil { return nil,errLab }
	cfg,err:=jc.Build()
	if err!=nil { return nil,errLab }
	instance,err:=core.New(cfg)
	if err!=nil { return nil,errLab }
	if err:=instance.Start();err!=nil {
		// The parent kills an unresponsive startup and waits for process exit.
		// No restart or second core inside this worker.
		_ = instance.Close()
		return nil,errLab
	}
	return instance,nil
}

func run(in io.Reader,out io.Writer) error {
	return workerproc.ServeConfigured(in,out,startLab)
}

func main() {
	var err error
	switch {
	case len(os.Args)==1:
		err=run(os.Stdin,os.Stdout)
	case len(os.Args)==2 && os.Args[1]=="--protected-egress":
		err=runProtected(os.Stdin,os.Stdout,false,nil)
	case len(os.Args)==2 && os.Args[1]=="--verified-protected-egress":
		image:=os.NewFile(4,"verified-image")
		if image==nil || image.Close()!=nil {os.Exit(2)}
		err=runProtected(os.Stdin,os.Stdout,false,nil)
	default:
		os.Exit(2)
	}
	if err!=nil { os.Exit(1) }
}
