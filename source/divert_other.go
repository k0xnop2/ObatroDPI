//go:build !windows

package main

func startEngine(Config, *TunnelClient) (func(), error) {
	return nil, trErr("paket motoru yalnızca Windows'ta çalışır")
}
