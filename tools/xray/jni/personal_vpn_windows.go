//go:build windows

package main

import "errors"

func newPersonalVpnSupervisor(_ string,_ []byte)(personalVpnSupervisor,error) {
	return nil,errors.New("personal VPN unavailable")
}
