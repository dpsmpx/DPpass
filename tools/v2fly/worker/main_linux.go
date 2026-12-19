//go:build linux

// DPpass host-only V2Fly candidate (D-142). Compiled in a separate
// pinned upstream module, never linked with Xray or shipped in the APK.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"bytes"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"

	core "github.com/v2fly/v2ray-core/v5"
	"github.com/v2fly/v2ray-core/v5/app/dispatcher"
	"github.com/v2fly/v2ray-core/v5/app/proxyman"
	_ "github.com/v2fly/v2ray-core/v5/app/proxyman/inbound"
	_ "github.com/v2fly/v2ray-core/v5/app/proxyman/outbound"
	clog "github.com/v2fly/v2ray-core/v5/common/log"
	vnet "github.com/v2fly/v2ray-core/v5/common/net"
	"github.com/v2fly/v2ray-core/v5/common/protocol"
	"github.com/v2fly/v2ray-core/v5/common/serial"
	"github.com/v2fly/v2ray-core/v5/dppass-workerproc"
	"github.com/v2fly/v2ray-core/v5/proxy/vmess"
	"github.com/v2fly/v2ray-core/v5/proxy/vmess/outbound"
	"github.com/v2fly/v2ray-core/v5/transport/internet"
	_ "github.com/v2fly/v2ray-core/v5/transport/internet/tcp"
	vtls "github.com/v2fly/v2ray-core/v5/transport/internet/tls"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

var errConfig = errors.New("v2fly worker: invalid candidate config")
var errDial = errors.New("v2fly worker: outbound socket refused")

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var labelPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

type candidateConfig struct {
	address netip.Addr
	port uint16
	id string
	serverName string
	cipher protocol.SecurityType
}

func validServerName(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Zone() == "" && !addr.IsUnspecified()
	}
	for _, label := range strings.Split(s, ".") {
		if !labelPattern.MatchString(label) {
			return false
		}
	}
	return true
}

// Only the five exact fields are accepted; no upstream JSON loader,
// external DNS, routes, arbitrary TLS settings or duplicate keys.
func parseConfig(data []byte) (candidateConfig, error) {
	var c candidateConfig
	d := json.NewDecoder(bytes.NewReader(data))
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') {
		return c, errConfig
	}
	seen := map[string]bool{}
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return c, errConfig
		}
		seen[key] = true
		switch key {
		case "address":
			var value string
			if d.Decode(&value) != nil {
				return c, errConfig
			}
			c.address, err = netip.ParseAddr(value)
			if err != nil || c.address.Zone() != "" || c.address.IsUnspecified() || c.address.IsMulticast() {
				return c, errConfig
			}
			c.address = c.address.Unmap()
		case "port":
			if d.Decode(&c.port) != nil || c.port == 0 {
				return c, errConfig
			}
		case "id":
			if d.Decode(&c.id) != nil || !uuidPattern.MatchString(c.id) {
				return c, errConfig
			}
		case "server_name":
			if d.Decode(&c.serverName) != nil || !validServerName(c.serverName) {
				return c, errConfig
			}
		case "cipher":
			var value string
			if d.Decode(&value) != nil {
				return c, errConfig
			}
			switch value {
			case "auto":
				c.cipher = protocol.SecurityType_AUTO
			case "aes-128-gcm":
				c.cipher = protocol.SecurityType_AES128_GCM
			case "chacha20-poly1305":
				c.cipher = protocol.SecurityType_CHACHA20_POLY1305
			default:
				return c, errConfig
			}
		default:
			return c, errConfig
		}
	}
	if tok, err = d.Token(); err != nil || tok != json.Delim('}') || len(seen) != 5 {
		return c, errConfig
	}
	if _, err := d.Token(); err != io.EOF {
		return c, errConfig
	}
	return c, nil
}

// The default V2Fly dialer logs controller errors and continues. Replace
// it before creating the instance; net.Dialer.ControlContext propagates
// denial before connect. Only the exact resolved VMess endpoint is legal.
type protectedDialer struct {
	endpoint netip.AddrPort
	protect func(int) error
}

var _ internet.SystemDialer = protectedDialer{}

func (p protectedDialer) Dial(ctx context.Context, src vnet.Address, dest vnet.Destination, opts *internet.SocketConfig) (net.Conn, error) {
	if p.protect == nil || dest.Network != vnet.Network_TCP || dest.Address == nil ||
		!dest.Address.Family().IsIP() || (src != nil && (!src.Family().IsIP() || !src.IP().IsUnspecified())) ||
		(opts != nil && !proto.Equal(opts, &internet.SocketConfig{})) {
		return nil, errDial
	}
	addr, ok := netip.AddrFromSlice(dest.Address.IP())
	if !ok || netip.AddrPortFrom(addr.Unmap(), uint16(dest.Port)) != p.endpoint {
		return nil, errDial
	}
	d := net.Dialer{
		Timeout: 10 * time.Second,
		ControlContext: func(ctx context.Context, _, _ string, raw syscall.RawConn) error {
			var denied error
			if err := raw.Control(func(fd uintptr) { denied = p.protect(int(fd)) }); err != nil || denied != nil || ctx.Err() != nil {
				return errDial
			}
			return nil
		},
	}
	network := "tcp6"
	if p.endpoint.Addr().Is4() {
		network = "tcp4"
	}
	return d.DialContext(ctx, network, p.endpoint.String())
}

func buildConfig(c candidateConfig) *core.Config {
	tls := &vtls.Config{ServerName: c.serverName, MinVersion: vtls.Config_TLS1_2}
	account := &vmess.Account{Id: c.id, SecuritySettings: &protocol.SecurityConfig{Type: c.cipher}}
	remote := &protocol.ServerEndpoint{
		Address: vnet.NewIPOrDomain(vnet.IPAddress(c.address.AsSlice())),
		Port: uint32(c.port),
		User: []*protocol.User{{Account: serial.ToTypedMessage(account)}},
	}
	sender := &proxyman.SenderConfig{
		StreamSettings: &internet.StreamConfig{
			ProtocolName: "tcp",
			SecurityType: serial.GetMessageType(tls),
			SecuritySettings: []*anypb.Any{serial.ToTypedMessage(tls)},
		},
	}
	// No listeners, direct fallback, subscription machinery or DNS app.
	return &core.Config{
		App: []*anypb.Any{
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		},
		Outbound: []*core.OutboundHandlerConfig{{
			Tag: "proxy",
			SenderSettings: serial.ToTypedMessage(sender),
			ProxySettings: serial.ToTypedMessage(&outbound.Config{Receiver: []*protocol.ServerEndpoint{remote}}),
		}},
	}
}

type discardLog struct{}
func (discardLog) Handle(clog.Message) {}

func startCore(data []byte, protect func(int) error) (*core.Instance, error) {
	c, err := parseConfig(data)
	if err != nil || protect == nil {
		return nil, errConfig
	}
	internet.UseAlternativeSystemDialer(protectedDialer{netip.AddrPortFrom(c.address, c.port), protect})
	instance, err := core.New(buildConfig(c))
	if err != nil {
		return nil, errConfig
	}
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		return nil, errConfig
	}
	return instance, nil
}

func run() error {
	clog.RegisterHandler(discardLog{})
	f := os.NewFile(workerproc.ProtectionFD, "worker-protection")
	client, err := workerproc.NewProtectionClient(f)
	_ = f.Close()
	if err != nil {
		return errDial
	}
	defer client.Close()
	if len(os.Args) == 2 && os.Args[1] == "--verified-data" {
		// The parent used the pinned executable fd only for exec.
		if err := syscall.Close(workerproc.VerifiedExecutableFD); err != nil { return errConfig }
		return runData(client)
	}
	if len(os.Args) == 2 && os.Args[1] == "--data" {
		return runData(client)
	}
	if len(os.Args) != 1 {
		return errConfig
	}
	return workerproc.ServeConfigured(os.Stdin, os.Stdout, func(data []byte) (io.Closer, error) {
		instance, err := startCore(data, client.Protect)
		if err != nil {
			return nil, err
		}
		return instance, nil
	})
}

func main() {
	if run() != nil {
		os.Exit(1)
	}
}
