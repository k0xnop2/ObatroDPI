package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type safeBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuf) bytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte{}, s.b.Bytes()...)
}

// ECH ile hem TCP hem HTTP/3 tüneli çalışmalı; telde iç ad değil dış ad görünmeli.
func TestTunnelECH(t *testing.T) {
	const inner, outer = "gizli-ic-ad.example", "gorunen-dis-ad.example"
	dir := t.TempDir()
	cert, fp, err := loadCert(filepath.Join(dir, "c.pem"))
	if err != nil {
		t.Fatal(err)
	}
	ech, err := loadECH(filepath.Join(dir, "ech.json"), outer)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := loadECH(filepath.Join(dir, "ech.json"), ""); err != nil || again.code() != ech.code() {
		t.Fatal("anahtar korunmadı", err)
	}

	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()

	// TCP sunucusu, önünde trafiği kaydeden bir aktarıcı.
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert},
		MinVersion: tls.VersionTLS13, EncryptedClientHelloKeys: ech.keys()})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go serveTunnel(l, "anahtar-anahtar-1234", true)
	var wire safeBuf
	tap, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tap.Close()
	go func() {
		for {
			c, err := tap.Accept()
			if err != nil {
				return
			}
			s, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				return
			}
			go func() { io.Copy(io.MultiWriter(s, &wire), c); s.Close() }()
			go func() { io.Copy(c, s); c.Close() }()
		}
	}()

	// HTTP/3 sunucusu, önünde Initial paketlerindeki SNI'yi kaydeden aktarıcı.
	ul, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	h3 := newH3Server("anahtar-anahtar-1234", cert, true, ech.keys()...)
	go h3.Serve(ul)
	defer h3.Close()
	var mu sync.Mutex
	var segments []cryptoSeg // ClientHello birden çok datagrama yayılır
	h3addr := relayUDPTest(t, ul.LocalAddr(), func(d []byte) [][]byte {
		if q, ok := openInitial(d); ok {
			if _, segs, ok := parseFrames(q.payload); ok {
				mu.Lock()
				for _, c := range segs {
					segments = append(segments, cryptoSeg{c.off, append([]byte{}, c.data...)})
				}
				mu.Unlock()
			}
		}
		return [][]byte{d}
	})

	check := func(mode, addr, code string) error {
		c := &TunnelClient{Addr: addr, Key: "anahtar-anahtar-1234", Fingerprint: fp, Mode: mode, SNI: inner, ECH: code}
		defer c.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		conn, err := c.Dial(ctx, echo.Addr().String())
		if err != nil {
			return err
		}
		defer conn.Close()
		conn.Write([]byte("selam"))
		b := make([]byte, 5)
		if _, err := io.ReadFull(conn, b); err != nil || string(b) != "selam" {
			t.Fatal(mode, string(b), err)
		}
		return nil
	}
	for _, m := range []struct{ mode, addr string }{{"tcp", tap.Addr().String()}, {"h3", h3addr}} {
		if err := check(m.mode, m.addr, ech.code()); err != nil {
			t.Fatal(m.mode, err)
		}
	}
	// İlk bağlantının ClientHello'su: ilk blok.
	mu.Lock()
	first := coalesce(segments)[0].data
	mu.Unlock()
	for name, b := range map[string][]byte{"tcp": wire.bytes(), "h3": first} {
		if !bytes.Contains(b, []byte(outer)) || bytes.Contains(b, []byte(inner)) {
			t.Fatalf("%s: dış ad %v, iç ad %v", name, bytes.Contains(b, []byte(outer)), bytes.Contains(b, []byte(inner)))
		}
	}
	// ECH kullanmayan eski istemci de bağlanabilmeli.
	for _, m := range []struct{ mode, addr string }{{"tcp", tap.Addr().String()}, {"h3", h3addr}} {
		if err := check(m.mode, m.addr, ""); err != nil {
			t.Fatal("ECH'siz", m.mode, err)
		}
	}
	// Yanlış anahtar: bağlantı kurulmamalı (açık metne düşülmez).
	other, _ := newECH(outer)
	if err := check("tcp", tap.Addr().String(), other.code()); err == nil {
		t.Fatal("yanlış ECH anahtarıyla bağlandı")
	}
	if err := check("tcp", tap.Addr().String(), "bozuk!"); err == nil {
		t.Fatal("bozuk ECH değeri kabul edildi")
	}
}
