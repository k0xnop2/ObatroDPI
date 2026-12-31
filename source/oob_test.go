package main

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

// Alıcının veri akışında fazladan bayt görünmemeli.
func TestOOB(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	rec := captureHello(t)
	got := make(chan []byte, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		b := make([]byte, len(rec))
		io.ReadFull(c, b)
		got <- b
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := sendHello(c, rec, Strategy{OOB: true}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(<-got, rec) {
		t.Fatal("akış bozuldu")
	}
}
