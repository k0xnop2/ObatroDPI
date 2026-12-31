package main

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestSocksTCP(t *testing.T) {
	target := echoTCP(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	p := &Proxy{Timeout: time.Second}
	go serveSocks(l, func() *Proxy { return p })
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	a, _ := net.ResolveTCPAddr("tcp", target)
	req := append([]byte{5, 1, 0, 5, 1, 0, 1}, a.IP.To4()...)
	c.Write(append(req, byte(a.Port>>8), byte(a.Port), 'o', 'k'))
	got := make([]byte, 14)
	if _, err := io.ReadFull(c, got); err != nil || string(got[12:]) != "ok" {
		t.Fatal(got, err)
	}
}
