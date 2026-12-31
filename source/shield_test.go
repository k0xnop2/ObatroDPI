package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestShield(t *testing.T) {
	if strings.Contains(enginePorts(true), "49152") || !strings.Contains(enginePorts(false), "49152") {
		t.Fatal("süzgeç")
	}
	for port, want := range map[int]bool{19300: true, 50050: true, 7500: false, 27015: false, 5200: false, 60000: false} {
		if voicePort(port) != want {
			t.Fatal(port)
		}
	}
}

func TestEscalation(t *testing.T) {
	const key = "anahtar-anahtar-1234"
	web := httptest.NewTLSServer(http.NotFoundHandler())
	defer web.Close()
	cert, fp, err := loadCert(filepath.Join(t.TempDir(), "c.pem"))
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go serveTunnel(l, key, true)
	p := &Proxy{Timeout: 2 * time.Second,
		Server: &TunnelClient{Addr: l.Addr().String(), Key: key, Fingerprint: fp, Mode: "tcp"}}
	tries := 0
	blocked := func(context.Context) (net.Conn, error) { tries++; return nil, errors.New("IP engeli") }
	for range 2 {
		c, _, err := p.route(context.Background(), name, web.Listener.Addr().String(), blocked, captureHello(t))
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	if !p.escalated(name) || tries != 1 {
		t.Fatal("tünele alınmadı", tries)
	}
}
