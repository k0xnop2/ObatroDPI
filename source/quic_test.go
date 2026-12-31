package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// RFC 9001 Ek A.1'deki örnek değerler.
func TestQUICKeys(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	k := clientKeys(quicV1, dcid)
	if hex.EncodeToString(k.key) != "1f369613dd76d5467730efcbe3b1a22d" ||
		hex.EncodeToString(k.iv) != "fa044b2f42a3fd3b46fb255c" ||
		hex.EncodeToString(k.hpBits) != "9f50449e04a0e810283a1e9933adedd2" {
		t.Fatalf("%x %x %x", k.key, k.iv, k.hpBits)
	}
}

// relayUDPTest, istemci ile sunucu arasında durur; istemci datagramlarını change'den geçirir.
func relayUDPTest(t *testing.T, server net.Addr, change func([]byte) [][]byte) string {
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.DialUDP("udp", nil, server.(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close(); back.Close() })
	var client *net.UDPAddr
	var mu sync.Mutex
	go func() {
		b := make([]byte, 65535)
		for {
			n, from, err := front.ReadFromUDP(b)
			if err != nil {
				return
			}
			mu.Lock()
			client = from
			mu.Unlock()
			for _, out := range change(append([]byte{}, b[:n]...)) {
				back.Write(out)
			}
		}
	}()
	go func() {
		b := make([]byte, 65535)
		for {
			n, err := back.Read(b)
			if err != nil {
				return
			}
			mu.Lock()
			to := client
			mu.Unlock()
			front.WriteToUDP(b[:n], to)
		}
	}()
	return front.LocalAddr().String()
}

// Parçalanmış el sıkışma gerçek bir QUIC sunucusunda kurulabilmeli; hiçbir
// CRYPTO çerçevesinde alan adının tamamı görünmemeli.
func TestQUICSplitHandshake(t *testing.T) {
	const host = "engelli-bir-site.example"
	cert, _, err := loadCert(filepath.Join(t.TempDir(), "c.pem"))
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []quic.Version{quic.Version1, quic.Version2} {
		for range 10 {
			cfg := &quic.Config{Versions: []quic.Version{version}}
			l, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"x"}}, cfg)
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				c, err := l.Accept(context.Background())
				if err != nil {
					return
				}
				s, err := c.AcceptStream(context.Background())
				if err != nil {
					return
				}
				io.Copy(s, s)
				s.Close()
			}()
			var gate quicGate
			var mu sync.Mutex
			rewritten := 0
			addr := relayUDPTest(t, l.Addr(), func(d []byte) [][]byte {
				v := gate.handle(quicRules{mode: quicFake}, "f", "1.2.3.4", d)
				if v.drop {
					t.Error("düşürüldü")
					return nil
				}
				if q, ok := openInitial(v.data); ok && !bytes.Equal(v.data, d) {
					_, segs, ok := parseFrames(q.payload)
					if !ok {
						t.Error("yeni çerçeveler okunamadı")
					}
					for _, s := range segs {
						if bytes.Contains(s.data, []byte(host)) {
							t.Error("alan adı tek parçada")
						}
					}
					if len(v.data) > quicMaxDatagram || len(v.data) < len(d) {
						t.Errorf("datagram boyu %d -> %d", len(d), len(v.data))
					}
					mu.Lock()
					rewritten++
					mu.Unlock()
				}
				if bytes.Contains(v.data, []byte(host)) {
					t.Error("telde alan adı")
				}
				return [][]byte{v.data}
			})
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			c, err := quic.DialAddr(ctx, addr, &tls.Config{ServerName: host, InsecureSkipVerify: true, NextProtos: []string{"x"}}, cfg)
			if err != nil {
				t.Fatalf("v%x: el sıkışma: %v", uint32(version), err)
			}
			s, err := c.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			s.Write([]byte("merhaba"))
			s.Close()
			got, err := io.ReadAll(s)
			if err != nil || string(got) != "merhaba" {
				t.Fatal(string(got), err)
			}
			mu.Lock()
			if rewritten == 0 {
				t.Fatal("hiçbir paket yeniden yazılmadı")
			}
			mu.Unlock()
			c.CloseWithError(0, "")
			l.Close()
			cancel()
		}
	}
}

func TestFakeInitial(t *testing.T) {
	d := fakeInitial("www.microsoft.com")
	q, ok := openInitial(d)
	if !ok || len(d) != 1200 {
		t.Fatal("sahte Initial açılamadı", len(d))
	}
	_, segs, ok := parseFrames(q.payload)
	if !ok || len(segs) != 1 {
		t.Fatal("çerçeve")
	}
	a, z, full, ok := scanSNI(segs[0].data)
	if !ok || !full || string(segs[0].data[a:z]) != "www.microsoft.com" {
		t.Fatal("SNI")
	}
}

func TestQUICGate(t *testing.T) {
	d := fakeInitial("gateway.discord.gg")
	rules := quicRules{mode: quicFrag, tunnel: []string{"discord.gg"}, server: true}
	var g quicGate
	if !g.handle(quicRules{mode: quicBlock}, "a", "ip", d).drop || !g.handle(quicRules{}, "a", "ip", d).drop {
		t.Fatal("engelle kipi geçirdi")
	}
	if !g.handle(rules, "b", "ip", d).drop || !g.handle(rules, "b", "ip", []byte{0x40, 1, 2}).drop {
		t.Fatal("tünel listesindeki site geçti")
	}
	rules = quicRules{mode: quicFrag, direct: []string{"discord.gg"}}
	if v := g.handle(rules, "c", "ip", d); v.drop || v.fake || v.frag || !bytes.Equal(v.data, d) {
		t.Fatal("doğrudan listesindeki siteye dokunuldu")
	}
	if v := g.handle(quicRules{mode: quicFrag}, "d", "ip", d); v.drop || !v.fake || !v.frag || bytes.Equal(v.data, d) {
		t.Fatal("parçalama uygulanmadı")
	}
	// Yanıtsız yeniden denemeler: önce IP parçalama bırakılır, sonra hedef engellenir.
	retry := func() quicVerdict {
		g.flows["d"].start = time.Now().Add(-time.Second)
		return g.handle(quicRules{mode: quicFrag}, "d", "ip", d)
	}
	retry()
	if v := retry(); v.drop || v.frag {
		t.Fatal("IP parçalama bırakılmadı")
	}
	if !retry().drop || !g.handle(quicRules{mode: quicSplit}, "yeni", "ip", d).drop {
		t.Fatal("yanıt vermeyen hedef engellenmedi")
	}
	if g.handle(quicRules{mode: quicSplit}, "e", "ip2", d).drop {
		t.Fatal("başka hedef etkilendi")
	}
}

// Bozuk girdi hiçbir zaman çökme üretmemeli.
func TestQUICGarbage(t *testing.T) {
	d := fakeInitial("a.example")
	var g quicGate
	for n := range len(d) {
		g.handle(quicRules{mode: quicSplit}, "f", "ip", d[:n])
	}
	for range 3000 {
		b := junk(1200)
		b[0], b[1], b[2], b[3], b[4] = 0xc0, 0, 0, 0, 1
		openInitial(b)
		parseFrames(junk(60))
		parseFrames(append([]byte{2}, junk(30)...))
		scanSNI(append([]byte{0, 0}, junk(40)...))
	}
}

func TestIPFragment(t *testing.T) {
	out := tcpPacket([]byte{10, 0, 0, 1}, []byte{93, 184, 216, 34}, 1, 2, 0)
	b := append([]byte{}, out.b[:20]...)
	b[9] = 17
	body := junk(1208)
	b = append(b, body...)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	p := ipFragment(b)
	if len(p) != 2 {
		t.Fatal("parçalanmadı")
	}
	off := int(binary.BigEndian.Uint16(p[1][6:])) * 8
	joined := append(append([]byte{}, p[0][20:]...), p[1][20:]...)
	if off != len(p[0])-20 || binary.BigEndian.Uint16(p[0][6:]) != 0x2000 || !bytes.Equal(joined, body) ||
		checksum(0, p[0][:20]) != 0 || checksum(0, p[1][:20]) != 0 || !bytes.Equal(p[0][4:6], p[1][4:6]) {
		t.Fatal("parça başlıkları")
	}
}

// Android yolu: gerçek UDP soketinde dört sahte paket, ardından parçalanmış asıl paket.
func TestSendQUIC(t *testing.T) {
	s, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c, err := net.Dial("udp", s.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	real := fakeInitial("asil-site.example")
	p := &Proxy{QUIC: quicFake, TTL: 4}
	if err := p.sendQUIC(c, s.LocalAddr().String(), real); err != nil {
		t.Fatal(err)
	}
	s.SetReadDeadline(time.Now().Add(2 * time.Second))
	b := make([]byte, 2000)
	for i := range 5 {
		n, err := s.Read(b)
		if err != nil {
			t.Fatal(i, err)
		}
		q, ok := openInitial(b[:n])
		if !ok {
			t.Fatal(i, "açılamadı")
		}
		_, segs, _ := parseFrames(q.payload)
		if i < 4 && !bytes.Contains(segs[0].data, []byte("www.microsoft.com")) {
			t.Fatal(i, "sahte paket değil")
		}
		if i == 4 && (len(segs) < 3 || bytes.Equal(b[:n], real)) {
			t.Fatal("asıl paket parçalanmadı", len(segs))
		}
	}
}
