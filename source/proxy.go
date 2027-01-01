package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Proxy struct {
	Direct    []string // bu son eklere dokunulmaz
	Tunnel    []string // bu son ekler tünelden geçer
	Server    *TunnelClient
	Resolve   func(context.Context, string) ([]string, error)
	Timeout   time.Duration
	best      sync.Map // alan adı -> strateji sırası
	UDPTunnel bool     // yalnızca Android: UDP sunucudan geçsin
	QUIC      string   // Android: QUIC kipi (bkz. quic.go)
	TTL       int      // Android: sahte QUIC paketinin TTL'i
	BadSum    bool
	wins      [16]atomic.Int32 // yöntem başına başarı: yeni sitelerde sırayı belirler

	Shield  bool     // Oyun Kalkanı: oyun UDP'sine dokunma
	blocked sync.Map // alan adı -> doğrudan yolun yeniden deneneceği an

	trOnce sync.Once
	tr     *http.Transport
}

var stats struct{ active, total, up, down atomic.Int64 }

type counter struct {
	r io.Reader
	n *atomic.Int64
}

func (c counter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

func (p *Proxy) exportBest() map[string]string {
	out := map[string]string{}
	p.best.Range(func(k, v any) bool {
		out[k.(string)] = strategies[v.(int)].Name
		return true
	})
	return out
}

func (p *Proxy) importBest(m map[string]string) {
	for host, name := range m {
		for i, s := range strategies {
			if s.Name == name {
				p.learn(host, i)
			}
		}
	}
}

func (p *Proxy) learn(host string, i int) {
	p.best.Store(host, i)
	p.wins[i].Add(1)
}

func (p *Proxy) forget() {
	p.best.Range(func(k, _ any) bool {
		p.best.Delete(k)
		return true
	})
	for i := range p.wins {
		p.wins[i].Store(0)
	}
}

// order: önce bu sitede işe yarayan, sonra genelde en çok işe yarayan yöntemler.
func (p *Proxy) order(host string) []int {
	out := make([]int, len(strategies))
	for i := range out {
		out[i] = i
	}
	slices.SortStableFunc(out, func(a, b int) int { return int(p.wins[b].Load() - p.wins[a].Load()) })
	if v, ok := p.best.Load(host); ok {
		k := slices.Index(out, v.(int))
		out = append([]int{v.(int)}, slices.Delete(out, k, k+1)...)
	}
	return out
}

func match(list []string, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range list {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
			return true
		}
	}
	return false
}

func (p *Proxy) isDirect(host string) bool { return match(p.Direct, host) }

func (p *Proxy) tunneled(host string) bool {
	return p.Server != nil && !p.isDirect(host) && match(p.Tunnel, host)
}

func (p *Proxy) dial(ctx context.Context, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if p.tunneled(host) {
		return p.Server.Dial(ctx, addr)
	}
	return p.dialDirect(ctx, addr)
}

func (p *Proxy) dialDirect(ctx context.Context, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if p.isDirect(host) {
		ctx = bypassVPN(ctx)
	}
	if p.isDirect(host) || net.ParseIP(host) != nil || host == "localhost" {
		return ownDial(ctx, "tcp", addr, p.Timeout)
	}
	ips, err := p.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		var c net.Conn
		if c, err = ownDial(ctx, "tcp", net.JoinHostPort(ip, port), p.Timeout); err == nil {
			return c, nil
		}
	}
	if err == nil {
		err = trErr("adres bulunamadı")
	}
	return nil, err
}

const (
	hedgeDelay  = 700 * time.Millisecond // yanıt gecikirse sıradaki yöntem de başlar
	maxParallel = 4
)

type attempt struct {
	i       int
	c       net.Conn
	resp    []byte
	err     error
	dialErr bool
}

// try, bir yöntemle bağlanıp sunucunun ilk yanıtını bekler.
func (p *Proxy) try(ctx context.Context, i int, hello []byte, dial func(context.Context) (net.Conn, error)) attempt {
	c, err := dial(ctx)
	if err != nil {
		return attempt{i: i, err: err, dialErr: true}
	}
	c.SetDeadline(time.Now().Add(p.Timeout))
	// Yarışı başka yöntem kazanırsa bekleyen okumayı kes.
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })
	buf := make([]byte, 4096)
	n := 0
	if err = sendHello(c, hello, strategies[i]); err == nil {
		n, err = c.Read(buf)
	}
	// 21 = TLS alert: yanıt sayılmaz.
	if stop() && n > 0 && buf[0] != 21 {
		c.SetDeadline(time.Time{})
		return attempt{i: i, c: c, resp: buf[:n]}
	}
	c.Close()
	if err == nil {
		err = trErr("TLS uyarısı alındı")
	}
	return attempt{i: i, err: err}
}

// race, yöntemleri aralıklarla başlatır; ilk geçerli yanıtı veren kazanır.
func (p *Proxy) race(ctx context.Context, host string, dial func(context.Context) (net.Conn, error), hello []byte) attempt {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	order := p.order(host)
	results := make(chan attempt, len(order))
	next, running := 0, 0
	start := func() {
		if next >= len(order) || running >= maxParallel {
			return
		}
		i := order[next]
		next++
		running++
		go func() { results <- p.try(ctx, i, hello, dial) }()
	}
	start()
	hedge := time.NewTicker(hedgeDelay)
	defer hedge.Stop()
	last := attempt{err: trErr("yöntem yok")}
	for running > 0 {
		select {
		case <-hedge.C:
			start()
		case r := <-results:
			running--
			if r.err == nil {
				cancel()
				go func(left int) { // geç kalan kazananları kapat
					for range left {
						if l := <-results; l.c != nil {
							l.c.Close()
						}
					}
				}(running)
				return r
			}
			last = r
			log.Printf(tr("%s: %s başarısız (%v)"), host, tr(strategies[r.i].Name), r.err)
			if r.dialErr {
				next = len(order) // adrese ulaşılamıyor: yeni deneme açma
			}
			start()
		}
	}
	return last
}

// connect, proxy isteğindeki adres için sunucunun ilk yanıtını getirir.
func (p *Proxy) connect(ctx context.Context, addr string, hello []byte) (net.Conn, []byte, error) {
	host, _, _ := net.SplitHostPort(addr)
	direct := func(ctx context.Context) (net.Conn, error) { return p.dialDirect(ctx, addr) }
	return p.route(ctx, host, addr, direct, hello)
}

// route: host kurallar için, tunnelAddr sunucuya, direct yerel yöntemler için.
func (p *Proxy) route(ctx context.Context, host, tunnelAddr string, direct func(context.Context) (net.Conn, error), hello []byte) (net.Conn, []byte, error) {
	if p.isDirect(host) {
		ctx = bypassVPN(ctx)
		r := p.try(ctx, 0, hello, direct)
		if r.err == nil {
			log.Printf(tr("%s -> doğrudan"), host)
		}
		return r.c, r.resp, r.err
	}
	viaTunnel := func(ctx context.Context) (net.Conn, error) { return p.Server.Dial(ctx, tunnelAddr) }
	if p.tunneled(host) || p.escalated(host) {
		r := p.try(ctx, 0, hello, viaTunnel)
		if r.err == nil {
			log.Printf(tr("%s -> tünel (%s)"), host, p.Server.Transport())
			return r.c, r.resp, nil
		}
		log.Printf(tr("%s: tünel başarısız, yerel yöntemler deneniyor (%v)"), host, r.err)
	}
	r := p.race(ctx, host, direct, hello)
	if r.err != nil {
		// Hiçbir yerel yöntem geçmedi (ör. IP engeli): yalnız bu site tünele alınır.
		if p.Server != nil && !p.tunneled(host) {
			if t := p.try(ctx, 0, hello, viaTunnel); t.err == nil {
				p.blocked.Store(host, time.Now().Add(30*time.Minute))
				log.Printf(tr("%s: doğrudan açılamadı, 30 dakika tünelden gidecek"), host)
				return t.c, t.resp, nil
			}
		}
		return nil, nil, r.err
	}
	p.learn(host, r.i)
	log.Printf("%s -> %s", host, tr(strategies[r.i].Name))
	return r.c, r.resp, nil
}

// escalated, sitenin geçici olarak tünele alınıp alınmadığını söyler.
func (p *Proxy) escalated(host string) bool {
	v, ok := p.blocked.Load(host)
	return ok && p.Server != nil && time.Now().Before(v.(time.Time))
}

// pipe, iki yönü de aktarır; bir yön bitince karşı tarafa yarı kapanış iletir.
func pipe(a, b net.Conn, ar io.Reader) {
	stats.active.Add(1)
	stats.total.Add(1)
	defer stats.active.Add(-1)
	done := make(chan struct{}, 2)
	cp := func(dst net.Conn, src io.Reader, n *atomic.Int64) {
		io.Copy(dst, counter{src, n})
		if t, ok := dst.(interface{ CloseWrite() error }); ok {
			t.CloseWrite()
		} else {
			dst.Close()
		}
		done <- struct{}{}
	}
	go cp(b, ar, &stats.up)
	go cp(a, b, &stats.down)
	<-done
	<-done
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		p.plain(w, r)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, tr("desteklenmiyor"), 500)
		return
	}
	client, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	client.SetDeadline(time.Time{})
	io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
	br := rw.Reader

	// TLS değilse (veya istemci susuyorsa) olduğu gibi aktar.
	client.SetReadDeadline(time.Now().Add(time.Second))
	head, _ := br.Peek(5)
	client.SetReadDeadline(time.Time{})
	if len(head) < 5 || head[0] != 22 {
		early, _ := br.Peek(br.Buffered())
		server, err := p.dial(context.Background(), r.Host)
		if err != nil {
			return
		}
		defer server.Close()
		server.Write(early)
		// Peek zaman aşımı bufio'da hata bırakabilir; doğrudan soketten oku.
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
	server, resp, err := p.connect(context.Background(), r.Host, hello)
	if err != nil {
		log.Printf(tr("%s: tüm yöntemler başarısız: %v"), r.Host, err)
		return
	}
	defer server.Close()
	if _, err := client.Write(resp); err != nil {
		return
	}
	early, _ := br.Peek(br.Buffered())
	rest := io.MultiReader(bytes.NewReader(early), client)
	pipe(client, server, rest)
}

// plain, şifresiz HTTP isteklerini iletir.
func (p *Proxy) plain(w http.ResponseWriter, r *http.Request) {
	if !r.URL.IsAbs() {
		http.Error(w, tr("bu bir proxy'dir"), 400)
		return
	}
	p.trOnce.Do(func() {
		p.tr = &http.Transport{IdleConnTimeout: 30 * time.Second,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) { return p.dial(ctx, addr) }}
	})
	out := r.Clone(r.Context())
	out.RequestURI = ""
	stripHop(out.Header)
	resp, err := p.tr.RoundTrip(out)
	if err != nil {
		http.Error(w, err.Error(), 502)
		return
	}
	defer resp.Body.Close()
	stripHop(resp.Header)
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

// stripHop, yalnızca tek atlama için geçerli başlıkları siler (RFC 9110 7.6.1).
func stripHop(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, k := range strings.Split(v, ",") {
			h.Del(strings.TrimSpace(k))
		}
	}
	for _, k := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authorization", "Te", "Trailer", "Upgrade"} {
		h.Del(k)
	}
}

// Probe, her yöntemle gerçek bir TLS el sıkışması dener.
func (p *Proxy) Probe(ctx context.Context, host string) []ProbeResult {
	var out []ProbeResult
	for i, s := range strategies {
		r := ProbeResult{Name: s.Name}
		start := time.Now()
		c, err := p.dialDirect(ctx, net.JoinHostPort(host, "443"))
		if err == nil {
			c.SetDeadline(time.Now().Add(p.Timeout))
			err = tls.Client(&helloConn{Conn: c, s: s}, &tls.Config{ServerName: host}).HandshakeContext(ctx)
			c.Close()
		}
		r.Millis = time.Since(start).Milliseconds()
		if err != nil {
			r.Error = err.Error()
		} else {
			r.OK = true
		}
		out = append(out, r)
		if r.OK {
			if _, had := p.best.Load(host); !had {
				p.learn(host, i)
			}
		}
	}
	return out
}

type ProbeResult struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Millis int64  `json:"ms"`
	Error  string `json:"error,omitempty"`
}

// helloConn, ilk yazmayı (ClientHello) seçilen yöntemle gönderir.
type helloConn struct {
	net.Conn
	s    Strategy
	sent bool
}

func (h *helloConn) Write(b []byte) (int, error) {
	if h.sent {
		return h.Conn.Write(b)
	}
	h.sent = true
	if err := sendHello(h.Conn, b, h.s); err != nil {
		return 0, err
	}
	return len(b), nil
}
