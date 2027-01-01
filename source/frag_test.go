package main

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func TestIPFragmentN(t *testing.T) {
	out := tcpPacket([]byte{10, 0, 0, 1}, []byte{93, 184, 216, 34}, 1, 2, 0)
	b := append([]byte{}, out.b[:20]...)
	b[9] = 17
	body := junk(2405)
	b = append(b, body...)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))

	for _, n := range []int{2, 3, 4, 8} {
		parts := ipFragmentN(b, n)
		if len(parts) < 2 || len(parts) > n {
			t.Fatalf("n=%d: parça sayısı %d", n, len(parts))
		}
		var joined []byte
		for i, part := range parts {
			if checksum(0, part[:20]) != 0 {
				t.Fatalf("n=%d: parça %d sağlaması bozuk", n, i)
			}
			mf := binary.BigEndian.Uint16(part[6:])&0x2000 != 0
			if (i < len(parts)-1) != mf {
				t.Fatalf("n=%d: parça %d MF bayrağı yanlış", n, i)
			}
			joined = append(joined, part[20:]...)
		}
		if !bytes.Equal(joined, body) {
			t.Fatalf("n=%d: veri bozuldu", n)
		}
	}
	if ipFragmentN(b, 1) != nil {
		t.Fatal("n=1 reddedilmeli")
	}
}

func TestTCPSplit(t *testing.T) {
	out := tcpPacket([]byte{10, 0, 0, 1}, []byte{93, 184, 216, 34}, 40000, 443, tcpACK|tcpPSH)
	data := []byte("16030100c8010000c4clienthello-sni-icerir-ornek")
	b := append(append([]byte{}, out.b[:40]...), data...)
	p := packet{b: b, proto: 6, ihl: 20, payload: 40}
	p.fix()
	seq0 := binary.BigEndian.Uint32(p.b[24:])

	parts := p.tcpSplit(7)
	if len(parts) != 2 {
		t.Fatal("bölünmedi")
	}
	p1, ok1 := parsePacket(parts[0])
	p2, ok2 := parsePacket(parts[1])
	if !ok1 || !ok2 {
		t.Fatal("ayrıştırma")
	}
	if !bytes.Equal(append(append([]byte{}, p1.data()...), p2.data()...), data) {
		t.Fatal("veri bozuldu")
	}
	seq1 := binary.BigEndian.Uint32(p1.b[p1.ihl+4:])
	seq2 := binary.BigEndian.Uint32(p2.b[p2.ihl+4:])
	if seq1 != seq0 || seq2 != seq0+7 {
		t.Fatalf("sıra numarası: %d %d (taban %d)", seq1, seq2, seq0)
	}
	if p1.tcpFlags()&tcpPSH != 0 {
		t.Fatal("ilk parçada PSH kalmamalı")
	}
	if p2.tcpFlags()&tcpPSH == 0 {
		t.Fatal("son parçada PSH kalmalı")
	}
	if checksum(0, p1.b[:20]) != 0 || checksum(0, p2.b[:20]) != 0 {
		t.Fatal("IP sağlaması")
	}
	if p.tcpSplit(0) != nil || p.tcpSplit(len(data)) != nil {
		t.Fatal("sınır dışı kesim reddedilmeli")
	}
}

func TestTTLLadder(t *testing.T) {
	if got := ttlLadder(0); len(got) != 1 || got[0] != 0 {
		t.Fatalf("badsum durumu: %v", got)
	}
	if got := ttlLadder(1); len(got) != 1 {
		t.Fatalf("alt sınır: %v", got)
	}
	if got := ttlLadder(32); len(got) != 3 || got[2] != 32 {
		t.Fatalf("üst sınır: %v", got)
	}
	if got := ttlLadder(5); len(got) != 3 || got[0] != 3 || got[2] != 5 {
		t.Fatalf("orta: %v", got)
	}
}

func TestSplitPoint(t *testing.T) {
	rec := captureHello(t)
	if sp := splitPoint(rec); sp <= 0 || sp >= len(rec) {
		t.Fatalf("kesim konumu: %d (len=%d)", sp, len(rec))
	}
	// yarım ClientHello
	i := bytes.Index(rec, []byte(name))
	for _, d := range [][]byte{rec, rec[:i+len(name)]} {
		if sp := splitPoint(d); sp <= i || sp >= i+len(name) {
			t.Fatalf("kesim alan adının içinde değil: %d", sp)
		}
	}
	if sp := splitPoint([]byte{22, 3, 3}); sp != 0 {
		t.Fatal("kısa veri 0 dönmeli")
	}
}

func TestRetryGuard(t *testing.T) {
	p := tcpPacket([]byte{10, 0, 0, 1}, []byte{93, 184, 216, 34}, 40000, 443, tcpACK)
	q := tcpPacket([]byte{10, 0, 0, 1}, []byte{93, 184, 216, 34}, 40001, 443, tcpACK)
	g, now := retryGuard{}, time.Now()
	if !g.allow(p, now) || !g.allow(p, now) || g.allow(p, now) {
		t.Fatal("üçüncü gönderim bölünmemeli")
	}
	if !g.allow(q, now) {
		t.Fatal("başka akış etkilenmemeli")
	}
	if !g.allow(p, now.Add(2*time.Minute)) {
		t.Fatal("sayaç zamanla sıfırlanmalı")
	}
}
