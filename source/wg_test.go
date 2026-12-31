package main

import (
	"strings"
	"testing"
)

func TestParseWG(t *testing.T) {
	k := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	c, err := parseWG("[Interface]\nPrivateKey = " + k + "\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey=" + k + "\nEndpoint = 203.0.113.1:51820\n")
	if err != nil || len(c.addrs) != 1 || len(c.dns) != 1 || !strings.Contains(c.uapi, "private_key=0000") {
		t.Fatal(c, err)
	}
	if _, err := parseWG("[Interface]\nPrivateKey = " + k); err == nil {
		t.Fatal("eksik dosya kabul edildi")
	}
}
