package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

const testKey = "anahtar-anahtar-1234"

func echoTCP(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return l.Addr().String()
}

func echoUDP(t *testing.T) string {
	u, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			u.WriteTo(b[:n], a)
		}
	}()
	return u.LocalAddr().String()
}

func startH3(t *testing.T, allowPrivate bool) (addr, fp string) {
	cert, fp, err := loadCert(t.TempDir() + "/s.pem")
	if err != nil {
		t.Fatal(err)
	}
	u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	srv := newH3Server(testKey, cert, allowPrivate)
	go srv.Serve(u)
	t.Cleanup(func() { srv.Close(); u.Close() })
	return u.LocalAddr().String(), fp
}

func client(t *testing.T, addr, key, fp, mode string) *TunnelClient {
	c := &TunnelClient{Addr: addr, Key: key, Fingerprint: fp, Mode: mode}
	t.Cleanup(c.Close)
	return c
}

func testContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestH3TCP(t *testing.T) {
	addr, fp := startH3(t, true)
	tc := client(t, addr, testKey, fp, "h3")
	target := echoTCP(t)
	for range 3 { // aynı QUIC bağlantısı üzerinde birden çok akış
		c, err := tc.Dial(testContext(t), target)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(10 * time.Second))
		msg := bytes.Repeat([]byte("obatro"), 50000)
		go func() {
			c.Write(msg)
			c.(interface{ CloseWrite() error }).CloseWrite()
		}()
		got, err := io.ReadAll(c)
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("%d/%d bayt: %v", len(got), len(msg), err)
		}
		c.Close()
	}
	if tc.Transport() != "HTTP/3" {
		t.Fatal(tc.Transport())
	}
}

func TestH3UDP(t *testing.T) {
	addr, fp := startH3(t, true)
	d, err := client(t, addr, testKey, fp, "h3").DialUDP(testContext(t), echoUDP(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	// 4000 bayt datagrama sığmaz: kapsül yolunu sınar.
	for _, size := range []int{4, 900, 4000} {
		msg := bytes.Repeat([]byte{byte(size)}, size)
		if err := d.send(msg); err != nil {
			t.Fatal(size, err)
		}
		got := make(chan []byte, 1)
		go func() { b, _ := d.recv(); got <- b }()
		select {
		case b := <-got:
			if !bytes.Equal(b, msg) {
				t.Fatalf("%d: %d bayt geldi", size, len(b))
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%d: yanıt yok", size)
		}
	}
}

func TestH3Rejects(t *testing.T) {
	addr, fp := startH3(t, true)
	target := echoTCP(t)
	if _, err := client(t, addr, "yanlis-anahtar-000000", fp, "h3").Dial(testContext(t), target); err == nil {
		t.Fatal("yanlış anahtar kabul edildi")
	}
	if _, err := client(t, addr, testKey, "00", "h3").Dial(testContext(t), target); err == nil {
		t.Fatal("yanlış parmak izi kabul edildi")
	}
	addr, fp = startH3(t, false)
	if _, err := client(t, addr, testKey, fp, "h3").Dial(testContext(t), target); err == nil {
		t.Fatal("iç ağ hedefi kabul edildi")
	}
}

// UDP'de dinleyen yoksa "auto" modu TCP tüneline düşmeli.
func TestAutoFallsBackToTCP(t *testing.T) {
	cert, fp, err := loadCert(t.TempDir() + "/s.pem")
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go serveTunnel(l, testKey, true)
	tc := client(t, l.Addr().String(), testKey, fp, "auto")
	c, err := tc.Dial(testContext(t), echoTCP(t))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if tc.Transport() != "TCP" {
		t.Fatal(tc.Transport())
	}
}

func TestPublicIPAndSkipFake(t *testing.T) {
	for ip, want := range map[string]bool{"8.8.8.8": true, "127.0.0.1": false, "10.0.0.1": false,
		"100.64.0.1": false, "169.254.169.254": false, "::1": false} {
		if publicIP(net.ParseIP(ip)) != want {
			t.Fatal(ip)
		}
	}
	rec := captureHello(t)
	dst := net.ParseIP("203.0.113.5")
	if !skipFake(rec, dst, []string{"example"}, nil) || skipFake(rec, dst, []string{"baska.tld"}, nil) ||
		!skipFake(rec, dst, nil, map[string]bool{"203.0.113.5": true}) {
		t.Fatal("sahte paket ayrımı")
	}
}

// Paketi sessizce yutan engel: sıradaki yöntem zaman aşımını beklemeden başlamalı.
func TestRaceBeatsSilentDrop(t *testing.T) {
	web := httptest.NewTLSServer(http.NotFoundHandler())
	defer web.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 8192)
				n, _ := c.Read(buf)
				if bytes.Contains(buf[:n], []byte(name)) {
					io.Copy(io.Discard, c)
					return
				}
				s, err := net.Dial("tcp", web.Listener.Addr().String())
				if err != nil {
					return
				}
				defer s.Close()
				s.Write(buf[:n])
				pipe(c, s, c)
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	p := &Proxy{Timeout: 5 * time.Second,
		Resolve: func(context.Context, string) ([]string, error) { return []string{"127.0.0.1"}, nil }}
	start := time.Now()
	c, resp, err := p.connect(testContext(t), net.JoinHostPort(name, port), captureHello(t))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if d := time.Since(start); d > 3*time.Second || resp[0] != 22 {
		t.Fatal(d, resp[0])
	}
	if first := p.order("yeni.example")[0]; first == 0 {
		t.Fatal("işe yarayan yöntem öne alınmadı")
	}
}
