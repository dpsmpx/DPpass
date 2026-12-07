//go:build linux

package main

import "github.com/dpsmpx/dppass/tools/xray/workerproc"

func newPersonalVpnSupervisor(path string,digest []byte)(personalVpnSupervisor,error) {
	return workerproc.NewVerifiedPersonalVpnSupervisor(path,digest)
}
