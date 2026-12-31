package main

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func tcpPacket(src, dst []byte, sport, dport uint16, flags byte) packet {
	b := make([]byte, 40)
	b[0], b[8], b[9], b[32], b[33] = 0x45, 64, 6, 0x50, flags
	copy(b[12:], src)
	copy(b[16:], dst)
	binary.BigEndian.PutUint16(b[20:], sport)
	binary.BigEndian.PutUint16(b[22:], dport)
	p := packet{b: b, proto: 6, ihl: 20, payload: 40}
	p.fix()
	return p
}

func TestVPNRedirect(t *testing.T) {
	app, site := []byte{192, 168, 1, 5}, []byte{93, 184, 216, 34}
	var n natTable
	if n.redirect(tcpPacket(app, site, 50000, 443, 0x10), nil) {
		t.Fatal("SYN görülmeyen bağlantı yönlendirildi")
	}
	p := tcpPacket(app, site, 50001, 443, 0x02)
	if !n.redirect(p, nil) || !p.src().Equal(net.IP(site)) || !p.dst().Equal(net.IP(app)) ||
		p.sport() != 50001 || p.dport() != vpnPort || checksum(0, p.b[:20]) != 0 {
		t.Fatal("gidiş çevirisi")
	}
	if port, ok := n.lookup(site, 50001); !ok || port != 443 {
		t.Fatal("tablo")
	}
	r := tcpPacket(app, site, vpnPort, 50001, 0x12)
	if !n.redirect(r, nil) || r.sport() != 443 || r.dport() != 50001 || !r.src().Equal(net.IP(site)) {
		t.Fatal("dönüş çevirisi")
	}
	if n.redirect(tcpPacket(app, []byte{192, 168, 1, 1}, 50002, 443, 0x02), nil) ||
		n.redirect(tcpPacket(app, site, 50003, 443, 0x02), map[string]bool{"93.184.216.34": true}) {
		t.Fatal("yerel ağ ya da tünel sunucusu yakalandı")
	}
}

func TestDNSName(t *testing.T) {
	q := append(make([]byte, 12), "\x07Discord\x03com\x00\x00\x01\x00\x01"...)
	if dnsName(q) != "discord.com" || dnsName(q[:15]) != "" {
		t.Fatal(dnsName(q))
	}
}

func TestTransparent(t *testing.T) {
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "tamam")
	}))
	defer web.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	p := &Proxy{Timeout: 3 * time.Second}
	go func() {
		c, err := l.Accept()
		if err == nil {
			p.Transparent(c, web.Listener.Addr().String())
		}
	}()
	c, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{ServerName: name, InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	b, err := io.ReadAll(c)
	if err != nil || len(b) == 0 {
		t.Fatal(err)
	}
	if _, ok := p.best.Load(name); !ok {
		t.Fatal("SNI okunmadı")
	}
}
