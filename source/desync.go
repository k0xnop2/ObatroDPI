package main

// Paket motorunun platformdan bağımsız parçaları.

import (
	"sync"
	"time"
)

// ttlTable, hedef başına sahte paket TTL'ini tutar. Aynı ClientHello yeniden
// gönderilirse TTL bir artırılır. (DPI cihazları çoğunlukla ICMP üretmediği
// için traceroute ile yer bulmak işe yaramıyor.)
type ttlTable struct {
	mu   sync.Mutex
	val  map[string]int
	seen map[string]time.Time
}

func newTTLTable() *ttlTable {
	return &ttlTable{val: map[string]int{}, seen: map[string]time.Time{}}
}

func (t *ttlTable) get(dst string, fallback int) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if v, ok := t.val[dst]; ok {
		return v
	}
	return fallback
}

// bump, bir hedefin TTL'ini bir artırır (cap'e kadar); aynı ClientHello'nun
// kısa sürede tekrar gönderildiği (retransmission) görüldüğünde çağrılır.
func (t *ttlTable) bump(dst string, from, cap int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	cur, ok := t.val[dst]
	if !ok || cur < from {
		cur = from
	}
	if cur < cap {
		cur++
	}
	t.val[dst] = cur
	t.seen[dst] = time.Now()
}

func (t *ttlTable) gc(maxAge time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	for k, at := range t.seen {
		if now.Sub(at) > maxAge {
			delete(t.val, k)
			delete(t.seen, k)
		}
	}
}

// rstGuard, araya sokulan RST'leri TTL farkından ayıklar. Sunucunun SYN+ACK'indeki
// TTL taban alınır; WinDivert'e geri yazılmayan paket düşmüş olur.
type rstBaseline struct {
	ttl int
	at  time.Time
}

type rstGuard struct {
	mu   sync.Mutex
	base map[string]rstBaseline
}

func newRSTGuard() *rstGuard {
	return &rstGuard{base: map[string]rstBaseline{}}
}

func (g *rstGuard) learn(key string, ttl int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.base[key] = rstBaseline{ttl: ttl, at: time.Now()}
}

// suspicious: taban yoksa RST'e dokunulmaz, gerçek bir RST'i yutmak daha kötü.
func (g *rstGuard) suspicious(key string, ttl int) bool {
	g.mu.Lock()
	b, ok := g.base[key]
	g.mu.Unlock()
	if !ok {
		return false
	}
	diff := b.ttl - ttl
	if diff < 0 {
		diff = -diff
	}
	return diff >= 2
}

func (g *rstGuard) gc(maxAge time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	for k, b := range g.base {
		if now.Sub(b.at) > maxAge {
			delete(g.base, k)
		}
	}
}

// voicePort, Discord sesli sohbetinin UDP portlarını tanır.
func voicePort(p int) bool { return p >= 19294 && p <= 19344 || p >= 50000 && p <= 50100 }

// enginePorts, paket motorunun yakalayacağı UDP portlarını verir. Kalkan açıkken
// yalnız ses portları yakalanır: oyun paketleri motora hiç girmez.
func enginePorts(shield bool) string {
	high := "udp.DstPort >= 49152"
	if shield {
		high = "(udp.DstPort >= 50000 and udp.DstPort <= 50100)"
	}
	return "((udp.DstPort >= 19294 and udp.DstPort <= 19344) or " + high + ")"
}
