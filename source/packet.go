package main

// IPv4 paket işleme ve sahte paket üretimi (platformdan bağımsız).

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"time"
)

type packet struct {
	b       []byte
	proto   byte // 6 TCP, 17 UDP
	ihl     int  // IP başlığı boyu
	payload int  // veri başlangıcı
}

func parsePacket(b []byte) (packet, bool) {
	if len(b) < 28 {
		return packet{}, false
	}
	var p packet
	var total int
	switch b[0] >> 4 {
	case 4:
		p = packet{proto: b[9], ihl: int(b[0]&15) * 4}
		total = int(binary.BigEndian.Uint16(b[2:]))
		// parçalanmış IP paketleri işlenmez
		if p.ihl < 20 || binary.BigEndian.Uint16(b[6:])&0x3fff != 0 {
			return packet{}, false
		}
	case 6: // uzantı başlıklı paketler işlenmez
		if len(b) < 48 {
			return packet{}, false
		}
		p = packet{proto: b[6], ihl: 40}
		total = 40 + int(binary.BigEndian.Uint16(b[4:]))
	default:
		return packet{}, false
	}
	if total > len(b) || total < p.ihl+8 {
		return packet{}, false
	}
	p.b = b[:total]
	switch p.proto {
	case 17:
		p.payload = p.ihl + 8
	case 6:
		if total < p.ihl+20 {
			return packet{}, false
		}
		p.payload = p.ihl + int(b[p.ihl+12]>>4)*4
	default:
		return packet{}, false
	}
	if p.payload < p.ihl+8 || p.payload > total {
		return packet{}, false
	}
	return p, true
}

func (p packet) v6() bool { return p.b[0]>>4 == 6 }

// addrs, kaynak ve hedef adresi yan yana döndürür.
func (p packet) addrs() []byte {
	if p.v6() {
		return p.b[8:40]
	}
	return p.b[12:20]
}

func (p packet) setTTL(v int) {
	if p.v6() {
		p.b[7] = byte(v)
	} else {
		p.b[8] = byte(v)
	}
}

func (p packet) data() []byte  { return p.b[p.payload:] }
func (p packet) src() net.IP   { return net.IP(p.addrs()[:len(p.addrs())/2]) }
func (p packet) dst() net.IP   { return net.IP(p.addrs()[len(p.addrs())/2:]) }
func (p packet) sport() uint16 { return binary.BigEndian.Uint16(p.b[p.ihl:]) }
func (p packet) dport() uint16 { return binary.BigEndian.Uint16(p.b[p.ihl+2:]) }

// Yalnızca TCP için: bayraklar.
// Üstü IP seviyesinde parçalanmamış TCP başlığı varsayar (parsePacket zaten bunu garanti eder).
const (
	tcpFIN = 1 << 0
	tcpSYN = 1 << 1
	tcpRST = 1 << 2
	tcpPSH = 1 << 3
	tcpACK = 1 << 4
)

func (p packet) tcpFlags() byte { return p.b[p.ihl+13] }

// ttl, paketin IP TTL/Hop Limit alanını okur (setTTL'nin tersi).
func (p packet) ttl() int {
	if p.v6() {
		return int(p.b[7])
	}
	return int(p.b[8])
}

func checksum(sum uint32, b []byte) uint16 {
	for ; len(b) > 1; b = b[2:] {
		sum += uint32(binary.BigEndian.Uint16(b))
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// fix, uzunluk ve sağlama alanlarını yeniden hesaplar.
func (p packet) fix() {
	b := p.b
	if p.v6() {
		binary.BigEndian.PutUint16(b[4:], uint16(len(b)-40))
	} else {
		binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
		b[10], b[11] = 0, 0
		binary.BigEndian.PutUint16(b[10:], checksum(0, b[:p.ihl]))
	}
	seg := b[p.ihl:]
	at := 16
	if p.proto == 17 {
		at = 6
		binary.BigEndian.PutUint16(seg[4:], uint16(len(seg)))
	}
	seg[at], seg[at+1] = 0, 0
	sum := uint32(p.proto) + uint32(len(seg))
	for a := p.addrs(); len(a) > 0; a = a[2:] {
		sum += uint32(binary.BigEndian.Uint16(a))
	}
	c := checksum(sum, seg)
	if c == 0 && p.proto == 17 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(seg[at:], c)
}

// fake, aynı başlıklarla sahte veri taşıyan bir kopya üretir.
// ttl > 0 ise paket sunucuya varmadan düşer; badSum ise sunucu atar.
func (p packet) fake(data []byte, ttl int, badSum bool) []byte {
	b := append(append([]byte{}, p.b[:p.payload]...), data...)
	q := packet{b: b, proto: p.proto, ihl: p.ihl, payload: p.payload}
	if ttl > 0 {
		q.setTTL(ttl)
	}
	q.fix()
	if badSum {
		at := p.ihl + 16
		if p.proto == 17 {
			at = p.ihl + 6
		}
		b[at] ^= 0x55
	}
	return b
}

// ttlLadder: base ve altındaki iki TTL. Üstüne çıkmaz, sahte paket sunucuya varmasın.
func ttlLadder(base int) []int {
	if base <= 0 {
		return []int{base}
	}
	seen := map[int]bool{}
	var out []int
	for _, d := range [3]int{-2, -1, 0} {
		t := base + d
		if t < 1 || t > 32 || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	if len(out) == 0 {
		out = []int{base}
	}
	return out
}

// tcpSplit, veriyi cut konumundan iki TCP segmentine böler.
func (p packet) tcpSplit(cut int) [][]byte {
	if p.proto != 6 {
		return nil
	}
	data := p.data()
	if cut <= 0 || cut >= len(data) {
		return nil
	}
	seq := binary.BigEndian.Uint32(p.b[p.ihl+4:])
	flags := p.b[p.ihl+13]
	mk := func(d []byte, seqOff uint32, keepPSH bool) []byte {
		b := append(append([]byte{}, p.b[:p.payload]...), d...)
		f := flags &^ tcpPSH
		if keepPSH {
			f = flags
		}
		binary.BigEndian.PutUint32(b[p.ihl+4:], seq+seqOff)
		b[p.ihl+13] = f
		q := packet{b: b, proto: p.proto, ihl: p.ihl, payload: p.payload}
		q.fix()
		return b
	}
	return [][]byte{mk(data[:cut], 0, false), mk(data[cut:], uint32(cut), true)}
}

// Bu kadar gönderimden sonra bölme bırakılır.
const splitRetry = 2

// retryGuard, yeniden gönderimleri sayar.
type retryGuard map[string]retryEntry

type retryEntry struct {
	n    int
	last time.Time
}

func (g retryGuard) allow(p packet, now time.Time) bool {
	key := string(p.addrs()) + string(p.b[p.ihl:p.ihl+8]) // adresler, portlar, sıra no
	e := g[key]
	if now.Sub(e.last) > time.Minute {
		e.n = 0
	}
	if len(g) >= 4096 {
		clear(g)
	}
	e.n++
	e.last = now
	g[key] = e
	return e.n <= splitRetry
}

// fakeSYN, gerçek bir SYN paketinin başlığını kopyalayıp sıra numarasını
// rastgele değiştirir: DPI'ın bağlantıyı farklı bir akış sanmasını, durum
// tablosuna yanlış bir giriş koymasını sağlayan "sahte el sıkışma" paketi.
// Düşük TTL ile gönderilir, sunucuya ulaşmadan ağda kaybolur.
func (p packet) fakeSYN(ttl int) []byte {
	b := append([]byte{}, p.b[:p.payload]...)
	q := packet{b: b, proto: p.proto, ihl: p.ihl, payload: p.payload}
	var r [4]byte
	rand.Read(r[:])
	binary.BigEndian.PutUint32(b[p.ihl+4:], binary.BigEndian.Uint32(r[:]))
	q.setTTL(ttl)
	q.fix()
	return b
}

// udpReply, giden pakete karşılık gelen yanıt paketini kurar.
func udpReply(out packet, data []byte) []byte {
	ihl := 20
	if out.v6() {
		ihl = 40
	}
	b := make([]byte, ihl+8+len(data))
	if out.v6() {
		b[0], b[6], b[7] = 0x60, 17, 64
		copy(b[8:24], out.dst())
		copy(b[24:40], out.src())
	} else {
		b[0], b[8], b[9] = 0x45, 64, 17
		copy(b[12:16], out.dst())
		copy(b[16:20], out.src())
	}
	binary.BigEndian.PutUint16(b[ihl:], out.dport())
	binary.BigEndian.PutUint16(b[ihl+2:], out.sport())
	copy(b[ihl+8:], data)
	packet{b: b, proto: 17, ihl: ihl, payload: ihl + 8}.fix()
	return b
}

// skipFake, sahte paket eklenmemesi gereken TLS el sıkışmalarını ayırır:
// kendi tünel sunucumuz ve "doğrudan" listesindeki siteler (banka, devlet).
func skipFake(payload []byte, dst net.IP, direct []string, own map[string]bool) bool {
	if own[dst.String()] {
		return true
	}
	if len(payload) <= 5 {
		return false
	}
	a, b, ok := findSNI(payload[5:])
	return ok && match(direct, string(payload[5+a:5+b]))
}

// fakeHello, zararsız bir alan adı için gerçek bir ClientHello üretir.
func fakeHello(host string) []byte {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	b.SetDeadline(time.Now().Add(2 * time.Second))
	go tls.Client(a, &tls.Config{ServerName: host, CurvePreferences: []tls.CurveID{tls.X25519}}).Handshake()
	h := make([]byte, 5)
	if _, err := io.ReadFull(b, h); err != nil {
		return nil
	}
	body := make([]byte, int(binary.BigEndian.Uint16(h[3:])))
	if _, err := io.ReadFull(b, body); err != nil {
		return nil
	}
	return append(h, body...)
}

func junk(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// ipFragmentN, IPv4 paketini en çok n parçaya böler. Bölünemezse nil.
func ipFragmentN(b []byte, n int) [][]byte {
	if len(b) < 20 || b[0]>>4 != 4 || n < 2 {
		return nil
	}
	ihl := int(b[0]&15) * 4
	body := b[ihl:]
	var cuts []int
	for i := 1; i < n; i++ {
		c := (i * len(body) / n) &^ 7 // 8 baytın katı
		if c < 8 || c >= len(body) || (len(cuts) > 0 && c <= cuts[len(cuts)-1]) {
			continue
		}
		cuts = append(cuts, c)
	}
	if len(cuts) == 0 {
		return nil
	}
	id := binary.BigEndian.Uint16(b[4:])
	for id == 0 {
		var r [2]byte
		rand.Read(r[:])
		id = binary.BigEndian.Uint16(r[:])
	}
	part := func(data []byte, off int, more bool) []byte {
		f := append(append([]byte{}, b[:ihl]...), data...)
		binary.BigEndian.PutUint16(f[2:], uint16(len(f)))
		binary.BigEndian.PutUint16(f[4:], id)
		flags := uint16(off / 8)
		if more {
			flags |= 0x2000
		}
		binary.BigEndian.PutUint16(f[6:], flags)
		f[10], f[11] = 0, 0
		binary.BigEndian.PutUint16(f[10:], checksum(0, f[:ihl]))
		return f
	}
	bounds := append(append([]int{0}, cuts...), len(body))
	out := make([][]byte, 0, len(bounds)-1)
	for i := 0; i < len(bounds)-1; i++ {
		out = append(out, part(body[bounds[i]:bounds[i+1]], bounds[i], i < len(bounds)-2))
	}
	return out
}

func ipFragment(b []byte) [][]byte { return ipFragmentN(b, 2) }
