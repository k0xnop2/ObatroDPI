package main

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"net"
	"sort"
	"time"
)

// jitter, lo-hi ms arasında rastgele bir bekleme döndürür.
func jitter(loMs, hiMs int) time.Duration {
	if hiMs <= loMs {
		return time.Duration(loMs) * time.Millisecond
	}
	return time.Duration(loMs+rand.IntN(hiMs-loMs+1)) * time.Millisecond
}

// findSNI, handshake verisi (TLS kayıt başlığı hariç) içinde alan adının yerini döndürür.
func findSNI(h []byte) (start, end int, ok bool) {
	p := 4 + 2 + 32 // handshake başlığı, sürüm, random
	need := func(n int) bool { return n >= 0 && p+n <= len(h) }
	skip := func(lenBytes int) bool {
		if !need(lenBytes) {
			return false
		}
		n := 0
		for i := 0; i < lenBytes; i++ {
			n = n<<8 | int(h[p+i])
		}
		p += lenBytes + n
		return p <= len(h)
	}
	if len(h) < p || h[0] != 1 || !skip(1) || !skip(2) || !skip(1) || !need(2) {
		return 0, 0, false
	}
	p += 2 // uzantıların toplam boyu
	for need(4) {
		typ := binary.BigEndian.Uint16(h[p:])
		n := int(binary.BigEndian.Uint16(h[p+2:]))
		p += 4
		if !need(n) {
			break
		}
		if typ == 0 && n >= 5 {
			l := int(binary.BigEndian.Uint16(h[p+3:]))
			if l > 0 && 5+l <= n {
				return p + 5, p + 5 + l, true
			}
		}
		p += n
	}
	return 0, 0, false
}

type Strategy struct {
	Name     string
	PerByte  bool // SNI'yi 1'er baytlık kayıtlara böl
	Split    bool // SNI'yi ortasından ikiye böl
	Multi    bool // SNI'yi rastgele uzunlukta 5-10 kayda böl
	Pace     bool // parçaları ayrı yazıp rastgele bekle (bkz. jitter)
	TCP      bool // SNI ortasından ayrı TCP parçaları gönder
	TCPMulti bool // TCP: tek kesim yerine her TLS kaydını ayrı TCP yazımıyla gönder
	Disorder bool // ilk TCP parçasını TTL=1 ile gönder (sıra bozma)
	OOB      bool // SNI ortasına acil veri baytı koy
}

// Ucuzdan agresife doğru denenir.
var strategies = []Strategy{
	{Name: "duz"},
	{Name: "kayit-bolme", Split: true},
	{Name: "tcp-bolme", TCP: true},
	{Name: "oob", OOB: true},
	{Name: "sira-bozma", TCP: true, Disorder: true},
	{Name: "kayit+tcp-bolme", Split: true, TCP: true},
	{Name: "kayit-bolme+bekleme", Split: true, Pace: true},
	{Name: "sni-bayt-bayt", PerByte: true},
	{Name: "sni-bayt-bayt+bekleme", PerByte: true, Pace: true},
	{Name: "coklu-kayit", Multi: true},
	{Name: "coklu-kayit+bekleme", Multi: true, Pace: true},
	{Name: "coklu-kayit+sira-bozma", Multi: true, TCP: true, Disorder: true},
	{Name: "coklu-tcp-bolme", Multi: true, TCP: true, TCPMulti: true},
	{Name: "coklu-tcp-bolme+sira-bozma", Multi: true, TCP: true, TCPMulti: true, Disorder: true},
}

// splitPoint, kesim yeri: alan adının ortası, yoksa verinin ortası.
func splitPoint(d []byte) int {
	if len(d) <= 6 {
		return 0
	}
	// büyük ClientHello iki pakete bölünebiliyor, findSNI yetmiyor
	if a, z, _, ok := scanSNI(d); ok {
		return a + (z-a)/2
	}
	return len(d) / 2
}

// fragment, tek bir ClientHello kaydını birden çok TLS kaydına çevirir.
func fragment(rec []byte, s Strategy) [][]byte {
	if len(rec) < 6 || rec[0] != 22 || (!s.Split && !s.PerByte && !s.Multi) {
		return [][]byte{rec}
	}
	body := rec[5:]
	a, b, ok := findSNI(body)
	if !ok {
		return [][]byte{rec}
	}
	var cuts []int
	switch {
	case s.PerByte:
		for i := a; i <= b; i++ {
			cuts = append(cuts, i)
		}
	case s.Multi:
		// sabit bir desen oluşmasın diye kesim sayısı ve yerleri rastgele
		span := b - a
		n := 4 + rand.IntN(6) // 4-9 ara kesim -> 5-10 parça
		if span < 2 {
			n = 0
		} else if n > span-1 {
			n = span - 1
		}
		pts := map[int]bool{}
		for len(pts) < n {
			pts[a+1+rand.IntN(span-1)] = true
		}
		for c := range pts {
			cuts = append(cuts, c)
		}
		sort.Ints(cuts)
	default:
		cuts = []int{a + (b-a)/2}
	}
	cuts = append(cuts, len(body))
	var out [][]byte
	prev := 0
	for _, c := range cuts {
		if c <= prev {
			continue
		}
		r := []byte{22, rec[1], rec[2], byte((c - prev) >> 8), byte(c - prev)}
		out = append(out, append(r, body[prev:c]...))
		prev = c
	}
	return out
}

func sendTCPSplit(c net.Conn, data []byte, cut int, disorder bool) error {
	if name := sniBytes(data); cut == 0 && name != nil {
		if i := bytes.Index(data, name[:len(name)/2+1]); i >= 0 {
			cut = i + len(name)/2
		}
	}
	if cut <= 0 || cut >= len(data) {
		cut = 1
	}
	tc, isTCP := c.(*net.TCPConn)
	if disorder && isTCP {
		if err := setTTL(tc, 1); err != nil {
			return err
		}
	}
	_, err := c.Write(data[:cut])
	if disorder && isTCP {
		time.Sleep(jitter(2, 18))
		if e := setTTL(tc, 64); err == nil {
			err = e
		}
	}
	if err != nil {
		return err
	}
	time.Sleep(jitter(2, 18))
	_, err = c.Write(data[cut:])
	return err
}

// sendTCPMulti, her kaydı ayrı yazar.
func sendTCPMulti(c net.Conn, parts [][]byte, disorder bool) error {
	tc, isTCP := c.(*net.TCPConn)
	for i, part := range parts {
		if i > 0 {
			time.Sleep(jitter(2, 8))
		}
		if disorder && i == 0 && isTCP {
			if err := setTTL(tc, 1); err != nil {
				return err
			}
		}
		_, err := c.Write(part)
		if disorder && i == 0 && isTCP {
			time.Sleep(jitter(2, 18)) // TTL geri alınmadan çıksın
			if e := setTTL(tc, 64); err == nil {
				err = e
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// sniBytes, mümkünse ilk kayıttaki alan adını döndürür.
func sniBytes(data []byte) []byte {
	if len(data) < 6 {
		return nil
	}
	n := 5 + int(binary.BigEndian.Uint16(data[3:]))
	if n > len(data) {
		return nil
	}
	if a, b, ok := findSNI(data[5:n]); ok {
		return data[5+a : 5+b]
	}
	return nil
}

func sendHello(c net.Conn, rec []byte, s Strategy) error {
	parts := fragment(rec, s)
	if s.OOB {
		tc, ok := c.(*net.TCPConn)
		if !ok {
			return trErr("oob yalnızca doğrudan TCP'de çalışır")
		}
		cut := 1
		if name := sniBytes(rec); name != nil {
			cut = bytes.Index(rec, name) + len(name)/2
		}
		if err := sendOOB(tc, append(append([]byte{}, rec[:cut]...), 'x')); err != nil {
			return err
		}
		time.Sleep(jitter(2, 18))
		_, err := c.Write(rec[cut:])
		return err
	}
	if s.TCP {
		if s.TCPMulti {
			return sendTCPMulti(c, parts, s.Disorder)
		}
		first := 0
		if len(parts) > 1 { // ilk TCP parçası, ilk kaydın sonundan hemen önce bitsin
			first = len(parts[0]) - 1
		}
		return sendTCPSplit(c, bytes.Join(parts, nil), first, s.Disorder)
	}
	if !s.Pace {
		var all []byte
		for _, p := range parts {
			all = append(all, p...)
		}
		_, err := c.Write(all)
		return err
	}
	for i, p := range parts {
		if i > 0 {
			time.Sleep(jitter(2, 18))
		}
		if _, err := c.Write(p); err != nil {
			return err
		}
	}
	return nil
}
