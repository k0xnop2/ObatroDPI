package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

const name = "engelli.example"

func captureHello(t *testing.T) []byte {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go tls.Client(a, &tls.Config{ServerName: name}).Handshake()
	h := make([]byte, 5)
	if _, err := io.ReadFull(b, h); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(h[3])<<8|int(h[4]))
	if _, err := io.ReadFull(b, body); err != nil {
		t.Fatal(err)
	}
	return append(h, body...)
}

func TestFragment(t *testing.T) {
	rec := captureHello(t)
	for _, s := range strategies {
		var joined, wire []byte
		for _, p := range fragment(rec, s) {
			joined = append(joined, p[5:]...)
			wire = append(wire, p...)
		}
		if !bytes.Equal(joined, rec[5:]) {
			t.Fatalf("%s: veri bozuldu", s.Name)
		}
		if got := bytes.Contains(wire, []byte(name)); got != (!s.Split && !s.PerByte && !s.Multi) {
			t.Fatalf("%s: SNI görünürlüğü yanlış: %v", s.Name, got)
		}
	}
}

// Sahte DPI: ilk okumada alan adını düz görürse bağlantıyı RST ile keser.
func fakeDPI(t *testing.T, backend string) string {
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
			go func() {
				defer c.Close()
				buf := make([]byte, 8192)
				n, _ := c.Read(buf)
				if bytes.Contains(buf[:n], []byte(name)) {
					c.(*net.TCPConn).SetLinger(0)
					return
				}
				s, err := net.Dial("tcp", backend)
				if err != nil {
					return
				}
				defer s.Close()
				s.Write(buf[:n])
				pipe(c, s, c)
			}()
		}
	}()
	return l.Addr().String()
}

func TestFailoverEndToEnd(t *testing.T) {
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "tamam")
	}))
	defer web.Close()
	_, port, _ := net.SplitHostPort(fakeDPI(t, web.Listener.Addr().String()))
	p := &Proxy{Timeout: 3 * time.Second,
		Resolve: func(context.Context, string) ([]string, error) { return []string{"127.0.0.1"}, nil }}
	px := httptest.NewServer(p)
	defer px.Close()
	pu, _ := url.Parse(px.URL)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy:           http.ProxyURL(pu),
		TLSClientConfig: &tls.Config{ServerName: name, InsecureSkipVerify: true}, // yalnızca test
	}}
	resp, err := client.Get("https://" + name + ":" + port + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "tamam" {
		t.Fatalf("yanıt: %q", b)
	}
	if v, ok := p.best.Load(name); !ok || v.(int) == 0 {
		t.Fatal("yöntem değiştirilmedi")
	}
}

func TestTunnel(t *testing.T) {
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
	cert, fp, err := loadCert(t.TempDir() + "/s.pem")
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go serveTunnel(l, "anahtar-anahtar-1234", true)
	tc := &TunnelClient{Addr: l.Addr().String(), Key: "anahtar-anahtar-1234", Fingerprint: fp, Mode: "tcp"}
	c, err := tc.Dial(context.Background(), echo.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	msg := bytes.Repeat([]byte("obatro"), 10000)
	go c.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatal("tünel verisi bozuk", err)
	}
	tc.Key = "yanlis"
	if _, err := tc.Dial(context.Background(), echo.Addr().String()); err == nil {
		t.Fatal("yanlış anahtar kabul edildi")
	}
}

// Her yöntemle gerçek TLS el sıkışması tamamlanmalı.
func TestAllStrategiesHandshake(t *testing.T) {
	web := httptest.NewTLSServer(http.NotFoundHandler())
	defer web.Close()
	for _, s := range strategies {
		c, err := net.Dial("tcp", web.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		err = tls.Client(&helloConn{Conn: c, s: s}, &tls.Config{ServerName: name, InsecureSkipVerify: true}).Handshake()
		c.Close()
		if err != nil {
			t.Fatalf("%s: %v", s.Name, err)
		}
	}
}

func TestPackets(t *testing.T) {
	out := make([]byte, 33)
	out[0], out[8], out[9] = 0x45, 128, 17
	copy(out[12:], []byte{10, 0, 0, 2, 1, 2, 3, 4})
	out[20], out[21], out[22], out[23] = 0xc0, 0x01, 0xc3, 0x50
	copy(out[28:], "merha")
	packet{b: out, proto: 17, ihl: 20, payload: 28}.fix()
	p, ok := parsePacket(out)
	if !ok || string(p.data()) != "merha" || p.dport() != 50000 {
		t.Fatal("ayrıştırma")
	}
	r, ok := parsePacket(udpReply(p, []byte("selam")))
	if !ok || !r.src().Equal(p.dst()) || r.dport() != p.sport() || checksum(0, r.b[:20]) != 0 {
		t.Fatal("yanıt paketi")
	}
	f, ok := parsePacket(p.fake(junk(8), 4, false))
	if !ok || f.b[8] != 4 || len(f.data()) != 8 || out[8] != 128 {
		t.Fatal("sahte paket")
	}
	if len(fakeHello("www.microsoft.com")) == 0 {
		t.Fatal("sahte ClientHello")
	}
}

func TestUDPTunnel(t *testing.T) {
	u, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	go func() {
		b := make([]byte, 2000)
		for {
			n, a, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			u.WriteTo(b[:n], a)
		}
	}()
	cert, fp, err := loadCert(t.TempDir() + "/s.pem")
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go serveTunnel(l, "anahtar-anahtar-1234", true)
	tc := &TunnelClient{Addr: l.Addr().String(), Key: "anahtar-anahtar-1234", Fingerprint: fp, Mode: "tcp"}
	c, err := tc.Dial(context.Background(), "udp:"+u.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	f := c.(*framed)
	c.SetDeadline(time.Now().Add(3 * time.Second))
	f.frame([]byte("ping"))
	d, err := f.next()
	if err != nil || string(d) != "ping" {
		t.Fatal(string(d), err)
	}
}

func TestIPv6Packet(t *testing.T) {
	b := make([]byte, 52)
	b[0], b[6], b[7], b[23], b[39] = 0x60, 17, 64, 1, 2
	b[40], b[42] = 0xc0, 0xc3
	p := packet{b: b, proto: 17, ihl: 40, payload: 48}
	p.fix()
	q, ok := parsePacket(b)
	r, ok2 := parsePacket(udpReply(q, []byte("x")))
	if !ok || !ok2 || !r.src().Equal(q.dst()) || r.dport() != q.sport() {
		t.Fatal("IPv6")
	}
	f, _ := parsePacket(q.fake([]byte("abc"), 3, false))
	if f.b[7] != 3 || b[7] != 64 {
		t.Fatal("IPv6 TTL")
	}
}

func TestLocalNamesAndDisorderIPv6(t *testing.T) {
	if !localName("modem") || !localName("nas.local") || localName("discord.com") {
		t.Fatal("yerel ad ayrımı")
	}
	l, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 yok")
	}
	defer l.Close()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := setTTL(c.(*net.TCPConn), 1); err != nil {
		t.Fatal(err)
	}
}
