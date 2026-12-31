//go:build !windows

package main

import "errors"

func startEngine(Config, *TunnelClient) (func(), error) {
	return nil, errors.New("paket motoru yalnızca Windows'ta çalışır")
}
