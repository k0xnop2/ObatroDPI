//go:build !windows

package main

import "errors"

func startVPN(Config, func() *Proxy) (func(), error) {
	return nil, errors.New("yerel VPN yalnızca Windows'ta çalışır")
}
