package main

// WinDivert 2.2 ile paket düzeyinde motor. Yönetici yetkisi gerekir.

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

type wdAddr struct {
	Timestamp int64
	Flags     uint32
	Reserved  uint32
	Data      [64]byte
}

const (
	flagOutbound = 1 << 17
	flagSums     = 7 << 21 // IP/TCP/UDP sağlamaları hazır
)

type divert struct {
	h                        uintptr
	recv, send, shut, closeP *syscall.LazyProc
}

func openDivert(filter string, priority int16) (*divert, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	// DLL yalnızca uygulamanın kendi klasöründen yüklenir.
	dll := syscall.NewLazyDLL(filepath.Join(filepath.Dir(exe), "WinDivert.dll"))
	if err := dll.Load(); err != nil {
		return nil, trErr("WinDivert.dll bulunamadı (exe ile aynı klasörde olmalı)")
	}
	f, err := syscall.BytePtrFromString(filter)
	if err != nil {
		return nil, err
	}
	h, _, e := dll.NewProc("WinDivertOpen").Call(uintptr(unsafe.Pointer(f)), 0, uintptr(priority), 0)
	if h == ^uintptr(0) {
		return nil, fmt.Errorf(tr("WinDivert açılamadı (yönetici olarak çalıştırın): %v"), e)
	}
	return &divert{h, dll.NewProc("WinDivertRecv"), dll.NewProc("WinDivertSend"),
		dll.NewProc("WinDivertShutdown"), dll.NewProc("WinDivertClose")}, nil
}

func (d *divert) read(buf []byte, a *wdAddr) (int, bool) {
	var n uint32
	ok, _, _ := d.recv.Call(d.h, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
		uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(a)))
	return int(n), ok != 0
}

func (d *divert) write(b []byte, a wdAddr) {
	d.send.Call(d.h, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0, uintptr(unsafe.Pointer(&a)))
}

type udpFlow struct {
	out    chan []byte
	cancel context.CancelFunc
}

type engine struct {
	d     *divert
	cfg   Config
	hello []byte
	mu    sync.Mutex
	flows map[string]*udpFlow
	seen  map[string]time.Time

	tc     *TunnelClient
	direct []string
	own    map[string]bool // tünel sunucusunun IP'leri

	ttl       *ttlTable            // AutoTTL: hedefe göre öğrenilen sahte paket TTL'i
	rst       *rstGuard            // RSTFilter: enjekte edilmiş RST ayıklama tabanı
	split     retryGuard           // TCPSplit: yeniden gönderimde bölmeyi bırak
	helloSeen map[string]time.Time // AutoTTL: aynı ClientHello'nun tekrarını (retransmission) yakalamak için
}

func startEngine(c Config, tc *TunnelClient) (func(), error) {
	// Discord ses: 19294-19344 ve 50000-50100, Roblox: 49152-65535
	ports := enginePorts(c.Shield)
	out := "(tcp.DstPort == 443 and tcp.PayloadLength > 0)"
	if c.SynDecoy {
		out += " or (tcp.DstPort == 443 and tcp.Syn == 1 and tcp.Ack == 0)"
	}
	out += " or (udp and " + ports + ")"
	filter := "(outbound and !loopback and !impostor and (" + out + "))"
	if c.RSTFilter {
		// Sahte RST'i ayıklamak için gerçek sunucudan gelen SYN+ACK'i de
		// görmemiz gerekir (taban TTL'i oradan öğrenilir).
		filter += " or (!outbound and !loopback and !impostor and tcp.SrcPort == 443 and " +
			"(tcp.Rst == 1 or (tcp.Syn == 1 and tcp.Ack == 1)))"
	}
	d, err := openDivert(filter, 0)
	if err != nil {
		return nil, err
	}
	if c.TTL < 1 || c.TTL > 32 {
		c.TTL = 4
	}
	e := &engine{d: d, cfg: c, hello: fakeHello("www.microsoft.com"),
		flows: map[string]*udpFlow{}, seen: map[string]time.Time{},
		tc: tc, direct: strings.Split(c.Direct, ","), own: map[string]bool{},
		ttl: newTTLTable(), rst: newRSTGuard(), helloSeen: map[string]time.Time{}, split: retryGuard{}}
	if host, _, err := net.SplitHostPort(c.Server); err == nil {
		ips, _ := net.LookupIP(host)
		for _, ip := range ips {
			e.own[ip.String()] = true
		}
	}
	done := make(chan struct{})
	go func() { e.run(); close(done) }()
	gcDone := make(chan struct{})
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				e.ttl.gc(10 * time.Minute)
				e.rst.gc(10 * time.Minute)
			case <-gcDone:
				return
			}
		}
	}()
	log.Print(tr("Paket motoru açık"))
	return func() {
		d.shut.Call(d.h, 3)
		<-done
		close(gcDone)
		d.closeP.Call(d.h)
		e.mu.Lock()
		for _, f := range e.flows {
			f.cancel()
		}
		e.mu.Unlock()
		log.Print(tr("Paket motoru kapandı"))
	}, nil
}

func (e *engine) run() {
	buf := make([]byte, 65575)
	for {
		var a wdAddr
		n, ok := e.d.read(buf, &a)
		if !ok {
			return
		}
		raw := append([]byte{}, buf[:n]...)
		p, ok := parsePacket(raw)
		if !ok {
			e.d.write(raw, a)
			continue
		}
		fa := a
		fa.Flags |= flagSums // ağ kartı bozuk sağlamayı düzeltmesin

		if a.Flags&flagOutbound == 0 { // inbound: yalnızca RSTFilter açıkken burada bir şey gelir
			e.handleInbound(p, raw, a)
			continue
		}

		if p.proto == 6 {
			fl := p.tcpFlags()
			if e.cfg.SynDecoy && fl&tcpSYN != 0 && fl&tcpACK == 0 && len(p.data()) == 0 {
				if !e.own[p.dst().String()] {
					ttl := e.cfg.TTL
					if e.cfg.AutoTTL {
						ttl = e.ttl.get(p.dst().String(), e.cfg.TTL)
					}
					ttls := []int{ttl}
					if e.cfg.FakeTTLLadder {
						ttls = ttlLadder(ttl)
					}
					for _, t := range ttls {
						e.d.write(p.fakeSYN(t), fa)
					}
				}
				e.d.write(raw, a)
				continue
			}
			if d := p.data(); len(d) > 5 && d[0] == 22 && d[5] == 1 && !skipFake(d, p.dst(), e.direct, e.own) {
				ttl := e.cfg.TTL
				if e.cfg.AutoTTL {
					ttl = e.ttl.get(p.dst().String(), e.cfg.TTL)
				}
				if e.hello != nil {
					fttl := ttl
					if e.cfg.BadSum {
						fttl = 0
					}
					ttls := []int{fttl}
					if e.cfg.FakeTTLLadder && !e.cfg.BadSum {
						ttls = ttlLadder(fttl)
					}
					for _, t := range ttls {
						e.d.write(p.fake(e.hello, t, e.cfg.BadSum), fa)
					}
					if e.cfg.AutoTTL {
						e.noteHello(p)
					}
				}
				if e.cfg.TCPSplit && e.split.allow(p, time.Now()) {
					if cut := splitPoint(d); cut > 0 {
						if parts := p.tcpSplit(cut); parts != nil {
							e.d.write(parts[1], fa)
							e.d.write(parts[0], fa)
							continue
						}
					}
				}
			}
			e.d.write(raw, a)
			continue
		}
		if e.own[p.dst().String()] {
			e.d.write(raw, a)
			continue
		}
		if e.cfg.UDPTunnel && e.tc != nil && !p.dst().IsPrivate() && p.dst().IsGlobalUnicast() {
			e.tunnel(p, a)
			continue
		}
		// UDP: yeni akışın başında kısa ömürlü sahte paketler
		key := fmt.Sprint(p.sport(), p.dst(), p.dport())
		if t, had := e.seen[key]; !had || time.Since(t) > 30*time.Second {
			if len(e.seen) > 4096 {
				clear(e.seen)
			}
			ttls := []int{e.cfg.TTL}
			if e.cfg.FakeTTLLadder {
				ttls = ttlLadder(e.cfg.TTL)
			}
			for i := 0; i < 3; i++ {
				for _, t := range ttls {
					e.d.write(p.fake(junk(32+i*16), t, false), fa)
				}
			}
		}
		e.seen[key] = time.Now()
		e.d.write(raw, a)
	}
}

// handleInbound, yalnızca RSTFilter açıkken filtreye düşen sunucu->istemci
// paketlerini işler: SYN+ACK gerçek sunucunun TTL'ini taban olarak bırakır,
// RST ise o tabanla karşılaştırılıp şüpheliyse (yazılmayıp) düşürülür.
func (e *engine) handleInbound(p packet, raw []byte, a wdAddr) {
	if p.proto != 6 {
		e.d.write(raw, a)
		return
	}
	key := fmt.Sprint(p.dport(), p.src(), p.sport()) // istemci portu, sunucu IP, sunucu portu
	fl := p.tcpFlags()
	if fl&tcpSYN != 0 && fl&tcpACK != 0 {
		e.rst.learn(key, p.ttl())
	} else if fl&tcpRST != 0 && e.cfg.RSTFilter && e.rst.suspicious(key, p.ttl()) {
		return // yazmıyoruz: WinDivert paketi sessizce düşürür
	}
	e.d.write(raw, a)
}

// noteHello, AutoTTL için: aynı (sport,dst,dport) akışında kısa sürede
// ikinci bir ClientHello görülürse bu bir TCP tekrar gönderimidir (ilk
// denemeye gerçek bir yanıt gelmemiştir) ve hedefin TTL'i bir artırılır.
func (e *engine) noteHello(p packet) {
	key := fmt.Sprint(p.sport(), p.dst(), p.dport())
	e.mu.Lock()
	t, had := e.helloSeen[key]
	if len(e.helloSeen) > 4096 {
		clear(e.helloSeen)
	}
	e.helloSeen[key] = time.Now()
	e.mu.Unlock()
	if had && time.Since(t) < 3*time.Second {
		e.ttl.bump(p.dst().String(), e.cfg.TTL, 16)
	}
}

func (e *engine) tunnel(p packet, a wdAddr) {
	key := fmt.Sprint(p.sport(), p.dst(), p.dport())
	e.mu.Lock()
	f := e.flows[key]
	if f == nil {
		ctx, cancel := context.WithCancel(context.Background())
		f = &udpFlow{out: make(chan []byte, 256), cancel: cancel}
		e.flows[key] = f
		go e.flow(ctx, key, f, p, a)
	}
	e.mu.Unlock()
	select {
	case f.out <- p.data():
	default: // kuyruk dolu: UDP olduğu için düşür
	}
}

func (e *engine) flow(ctx context.Context, key string, f *udpFlow, first packet, a wdAddr) {
	defer func() {
		f.cancel()
		e.mu.Lock()
		delete(e.flows, key)
		e.mu.Unlock()
	}()
	target := net.JoinHostPort(first.dst().String(), strconv.Itoa(int(first.dport())))
	conn, err := e.tc.DialUDP(ctx, target)
	if err != nil {
		log.Printf(tr("UDP tünel %s: %v"), target, err)
		time.Sleep(3 * time.Second)
		return
	}
	defer conn.Close()
	log.Printf(tr("UDP tünel açıldı: %s"), target)
	a.Flags = a.Flags&^flagOutbound | flagSums
	activity := make(chan struct{}, 1)
	go func() {
		defer f.cancel()
		for {
			data, err := conn.recv()
			if err != nil {
				return
			}
			if len(data) == 0 {
				continue
			}
			e.d.write(udpReply(first, data), a)
			select {
			case activity <- struct{}{}:
			default:
			}
		}
	}()
	idle := time.NewTimer(time.Minute)
	for {
		select {
		case d := <-f.out:
			if len(d) == 0 || len(d) > maxData {
				continue
			}
			if conn.send(d) != nil {
				return
			}
		case <-activity:
		case <-idle.C:
			return
		case <-ctx.Done():
			return
		}
		idle.Reset(time.Minute)
	}
}
