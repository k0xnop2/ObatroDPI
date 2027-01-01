package main

// Yerel VPN modunun platformdan bağımsız kısmı.
// Uygulamaların TCP 80/443 bağlantıları paket düzeyinde bu bilgisayardaki dinleyiciye
// yansıtılır; DNS sorguları DoH ile yanıtlanır. Dışarıda sunucu gerekmez.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Obatro'nun kendi TCP bağlantıları bu kaynak portlarını kullanır; VPN süzgeci
// bunları yakalamaz (yoksa trafik kendine döner). Windows geçici portları 49152+.
const (
	ownPortLow  = 20000
	ownPortHigh = 24999
	vpnPort     = 8882
)

var vpnActive atomic.Bool

func portBusy(err error) bool {
	var e syscall.Errno
	return errors.As(err, &e) && (e == syscall.EADDRINUSE || e == syscall.EACCES ||
		e == syscall.Errno(10048) || e == syscall.Errno(10013)) // WSAEADDRINUSE, WSAEACCES
}

// ownDial, VPN açıkken ayrılmış port aralığından bağlanır.
func ownDial(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
	if n := wgNet.Load(); n != nil && ctx.Value(bypassKey{}) == nil {
		dctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return n.DialContext(dctx, network, addr)
	}
	if !vpnActive.Load() || !strings.HasPrefix(network, "tcp") {
		return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, addr)
	}
	var c net.Conn
	var err error
	for range 16 {
		port := ownPortLow + mrand.IntN(ownPortHigh-ownPortLow+1)
		d := &net.Dialer{Timeout: timeout, LocalAddr: &net.TCPAddr{Port: port}}
		if c, err = d.DialContext(ctx, network, addr); err == nil || !portBusy(err) {
			break
		}
	}
	return c, err
}

// adres çevirisi

type natKey struct {
	ip   netip.Addr // asıl hedef
	port uint16     // uygulamanın kaynak portu
}

type natEntry struct {
	port uint16 // asıl hedef portu
	seen time.Time
}

type natTable struct {
	mu sync.Mutex
	m  map[natKey]*natEntry
}

func keyOf(ip net.IP, port uint16) natKey {
	a, _ := netip.AddrFromSlice(ip)
	return natKey{a.Unmap(), port}
}

// lookup, dinleyiciye gelen bağlantının asıl hedef portunu döndürür.
func (n *natTable) lookup(ip net.IP, port uint16) (uint16, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	e := n.m[keyOf(ip, port)]
	if e == nil {
		return 0, false
	}
	e.seen = time.Now()
	return e.port, true
}

// turnAround, giden paketi gelen pakete çevirir: adresler yer değiştirir.
func turnAround(p packet, sport, dport uint16) {
	a := p.addrs()
	h := len(a) / 2
	for i := range h {
		a[i], a[h+i] = a[h+i], a[i]
	}
	binary.BigEndian.PutUint16(p.b[p.ihl:], sport)
	binary.BigEndian.PutUint16(p.b[p.ihl+2:], dport)
	p.fix()
}

// redirect, paketi yerinde değiştirir; true ise paket "gelen" olarak enjekte edilmeli.
func (n *natTable) redirect(p packet, own map[string]bool) bool {
	if p.proto != 6 {
		return false
	}
	if p.sport() == vpnPort { // dinleyiciden uygulamaya dönen yanıt
		port, ok := n.lookup(p.dst(), p.dport())
		if ok {
			turnAround(p, port, p.dport())
		}
		return ok
	}
	dport := p.dport()
	if (dport != 443 && dport != 80) || own[p.dst().String()] || !publicIP(p.dst()) {
		return false
	}
	k := keyOf(p.dst(), p.sport())
	syn := p.b[p.ihl+13]&0x12 == 0x02 // SYN var, ACK yok
	n.mu.Lock()
	if n.m == nil {
		n.m = map[natKey]*natEntry{}
	}
	e := n.m[k]
	if syn {
		if len(n.m) > 4096 {
			for key, old := range n.m {
				if time.Since(old.seen) > 10*time.Minute {
					delete(n.m, key)
				}
			}
		}
		e = &natEntry{port: dport}
		n.m[k] = e
	}
	// VPN açılmadan önce kurulmuş bağlantılara dokunulmaz.
	ok := e != nil && e.port == dport
	if ok {
		e.seen = time.Now()
	}
	n.mu.Unlock()
	if ok {
		turnAround(p, p.sport(), vpnPort)
	}
	return ok
}

// DNS

// dnsName, sorgudaki alan adını döndürür.
func dnsName(q []byte) string {
	var labels []string
	for i := 12; i < len(q); {
		n := int(q[i])
		if n == 0 {
			return strings.ToLower(strings.Join(labels, "."))
		}
		if n > 63 || i+1+n > len(q) {
			break
		}
		labels = append(labels, string(q[i+1:i+1+n]))
		i += 1 + n
	}
	return ""
}

// dohExchange, ham DNS sorgusunu DoH ile iletir (RFC 8484).
func dohExchange(ctx context.Context, q []byte) ([]byte, error) {
	var last error = trErr("DoH sunucusu yok")
	for i, s := range dohServers {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			"https://"+s.host+"/dns-query", bytes.NewReader(q))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		resp, err := dohClients[i].Do(req)
		if err != nil {
			last = err
			continue
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if err == nil && resp.StatusCode == http.StatusOK && len(b) >= 12 {
			return b, nil
		}
		last = trErr("DoH yanıtı geçersiz")
	}
	return nil, last
}

// yansıtılan bağlantılar

// Transparent, asıl hedefi dst olan bir bağlantıyı işler.
func (p *Proxy) Transparent(client net.Conn, dst string) {
	defer client.Close()
	host, port, err := net.SplitHostPort(dst)
	if err != nil {
		return
	}
	direct := func(ctx context.Context) (net.Conn, error) { return ownDial(ctx, "tcp", dst, p.Timeout) }
	br := bufio.NewReaderSize(client, 1<<15)
	client.SetReadDeadline(time.Now().Add(time.Second))
	head, _ := br.Peek(5)
	client.SetReadDeadline(time.Time{})
	if len(head) < 5 || head[0] != 22 { // TLS değil: olduğu gibi aktar
		early, _ := br.Peek(br.Buffered())
		server, err := direct(context.Background())
		if err != nil {
			return
		}
		defer server.Close()
		server.Write(early)
		pipe(client, server, client)
		return
	}
	n := int(binary.BigEndian.Uint16(head[3:]))
	if n > 1<<14 {
		return
	}
	hello := make([]byte, 5+n)
	client.SetReadDeadline(time.Now().Add(p.Timeout))
	if _, err := io.ReadFull(br, hello); err != nil {
		return
	}
	client.SetReadDeadline(time.Time{})
	if a, b, ok := findSNI(hello[5:]); ok {
		host = string(hello[5+a : 5+b])
	}
	server, resp, err := p.route(context.Background(), host, net.JoinHostPort(host, port), direct, hello)
	if err != nil {
		log.Printf(tr("%s: tüm yöntemler başarısız: %v"), host, err)
		return
	}
	defer server.Close()
	if _, err := client.Write(resp); err != nil {
		return
	}
	early, _ := br.Peek(br.Buffered())
	pipe(client, server, io.MultiReader(bytes.NewReader(early), client))
}
