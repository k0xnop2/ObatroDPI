//go:build !windows

package main

func startVPN(Config, func() *Proxy) (func(), error) {
	return nil, trErr("yerel VPN yalnızca Windows'ta çalışır")
}
