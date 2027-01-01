package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	uiAddr    = "127.0.0.1:8880"
	proxyAddr = "127.0.0.1:8881"
)

//go:embed ui.html
var uiHTML string

type Config struct {
	Direct      string `json:"direct"`
	Tunnel      string `json:"tunnel"`
	Server      string `json:"server"`
	Key         string `json:"key"`
	Fingerprint string `json:"fingerprint"`
	Chaff       bool   `json:"chaff"`
	Engine      bool   `json:"engine"`
	BadSum      bool   `json:"badsum"`
	UDPTunnel   bool   `json:"udptunnel"`
	TTL         int    `json:"ttl"`
	Transport   string `json:"transport"` // auto, h3, tcp
	SNI         string `json:"sni"`       // tünelde gösterilecek alan adı
	WG          string `json:"wg"`        // hazır VPN: WireGuard .conf içeriği
	VPN         bool   `json:"vpn"`       // yerel VPN: sistem proxy'si yerine paket yönlendirme
	AutoTTL     bool   `json:"autottl"`   // sahte paket TTL'sini hedefe göre kendiliğinden ayarla
	SynDecoy    bool   `json:"syndecoy"`  // SYN öncesi sahte SYN ile DPI durum tablosunu boz
	RSTFilter   bool   `json:"rstfilter"` // enjekte edilmiş sahte RST paketlerini düşür
	TCPSplit    bool   `json:"tcpsplit"`  // ClientHello'yu iki TCP parçasına böl

	FakeTTLLadder bool `json:"fakettlladder"` // sahte paketleri üç TTL ile gönder
	QUICFragN     int  `json:"quicfragn"`     // QUIC IP parça sayısı (2-6)

	QUIC        string `json:"quic"`       // block (boş), split, fake, frag
	Shield      bool   `json:"shield"`     // Oyun Kalkanı
	ECH         string `json:"ech"`        // tünel sunucusunun ECHConfigList'i (base64)
}

var defaults = Config{
	TTL:    4,
	Shield: true,
	Direct: "gov.tr,edu.tr,bank.tr,ziraatbank.com.tr,isbank.com.tr,garantibbva.com.tr,yapikredi.com.tr,akbank.com,vakifbank.com.tr,halkbank.com.tr",
	Tunnel: "roblox.com,rbxcdn.com,discord.com,discord.gg,discordapp.com",
}

type logBuffer struct {
	mu    sync.Mutex
	lines []string
}

func (l *logBuffer) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, strings.TrimSpace(string(b)))
	if len(l.lines) > 200 {
		l.lines = l.lines[len(l.lines)-200:]
	}
	return len(b), nil
}

func (l *logBuffer) get() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string{}, l.lines...)
}

type App struct {
	mu    sync.RWMutex
	cfg   Config
	proxy *Proxy
	on    bool
	path  string
	token string
	logs  logBuffer
	quit  chan struct{}
	once  sync.Once

	stopEngine func()
	tunnel     *TunnelClient
	stopVPN    func()
}

// syncRouting, trafiğin Obatro'ya nasıl geleceğini ayarlar: yerel VPN ya da sistem proxy'si.
// a.mu kilitliyken çağrılır.
func (a *App) syncRouting() error {
	if a.stopVPN != nil {
		a.stopVPN()
		a.stopVPN = nil
	}
	if !a.on {
		return setSystemProxy(false, proxyAddr)
	}
	if !a.cfg.VPN {
		return setSystemProxy(true, proxyAddr)
	}
	// current() kilit alır; dinleyici onu yalnızca kendi goroutine'inde çağırır.
	stop, err := startVPN(a.cfg, func() *Proxy { p, _, _ := a.current(); return p })
	if err != nil {
		if e := setSystemProxy(true, proxyAddr); e != nil {
			return fmt.Errorf(tr("yerel VPN açılamadı: %v; proxy de ayarlanamadı: %v"), err, e)
		}
		return fmt.Errorf(tr("yerel VPN açılamadı, sistem proxy'si kullanılıyor: %v"), err)
	}
	a.stopVPN = stop
	return setSystemProxy(false, proxyAddr)
}

// syncEngine, motoru bağlantı durumuna göre açar/kapatır. a.mu kilitliyken çağrılır.
func (a *App) syncEngine() error {
	if a.stopEngine != nil {
		a.stopEngine()
		a.stopEngine = nil
	}
	if !a.on || !a.cfg.Engine {
		return nil
	}
	stop, err := startEngine(a.cfg, a.tunnel)
	a.stopEngine = stop
	return err
}

func (a *App) apply(c Config) {
	p := &Proxy{Direct: strings.Split(c.Direct, ","), Tunnel: strings.Split(c.Tunnel, ","),
		Resolve: dohLookup, Timeout: 4 * time.Second, UDPTunnel: c.UDPTunnel,
		QUIC: c.QUIC, TTL: c.TTL, BadSum: c.BadSum, Shield: c.Shield}
	a.mu.Lock()
	defer a.mu.Unlock()
	// Sunucu ayarları değişmediyse açık QUIC bağlantısı korunur.
	old := a.cfg
	same := a.tunnel != nil && old.Server == c.Server && old.Key == c.Key &&
		old.Fingerprint == c.Fingerprint && old.Chaff == c.Chaff && old.Transport == c.Transport && old.SNI == c.SNI && old.ECH == c.ECH
	if !same {
		if a.tunnel != nil {
			a.tunnel.Close()
			a.tunnel = nil
		}
		if c.Server != "" {
			a.tunnel = &TunnelClient{Addr: c.Server, Key: c.Key, Fingerprint: c.Fingerprint, Chaff: c.Chaff, Mode: c.Transport, SNI: c.SNI, ECH: c.ECH}
		}
	}
	p.Server = a.tunnel
	if a.proxy != nil {
		p.importBest(a.proxy.exportBest()) // öğrenilen yöntemler kaybolmasın
	}
	a.cfg, a.proxy = c, p
}

func (a *App) vpnRunning() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.stopVPN != nil
}

func (a *App) langFile() string { return filepath.Join(filepath.Dir(a.path), "lang") }

func (a *App) strategyFile() string { return filepath.Join(filepath.Dir(a.path), "strategies.json") }

func (a *App) saveStrategies() {
	p, _, _ := a.current()
	if b, err := json.Marshal(p.exportBest()); err == nil {
		os.MkdirAll(filepath.Dir(a.path), 0o700)
		os.WriteFile(a.strategyFile(), b, 0o600)
	}
}

func (a *App) current() (*Proxy, Config, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.proxy, a.cfg, a.on
}

func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, _, _ := a.current()
	p.ServeHTTP(w, r)
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func (a *App) ui() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Android'de her uygulama 127.0.0.1'e bağlanabilir: sayfa (ve içindeki belirteç) sır ister.
		if s := os.Getenv("OBATRO_UI_SECRET"); s != "" && subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("s")), []byte(s)) != 1 {
			http.Error(w, tr("yetkisiz"), 403)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Write([]byte(strings.Replace(uiHTML, "__TOKEN__", a.token, 1)))
	})
	api := func(path string, h http.HandlerFunc) {
		m.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.Header.Get("X-Token") != a.token {
				http.Error(w, tr("yetkisiz"), 403)
				return
			}
			h(w, r)
		})
	}
	api("/api/state", func(w http.ResponseWriter, _ *http.Request) {
		_, c, on := a.current()
		p, _, _ := a.current()
		transport := ""
		if p.Server != nil {
			transport = p.Server.Transport()
		}
		reply(w, map[string]any{"config": c, "on": on, "logs": a.logs.get(), "transport": transport, "vpn": a.vpnRunning(),
			"learned": p.exportBest(), "stats": map[string]int64{"active": stats.active.Load(),
				"total": stats.total.Load(), "up": stats.up.Load(), "down": stats.down.Load()}})
	})
	api("/api/lang", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 8))
		english.Store(string(b) == "en")
		os.MkdirAll(filepath.Dir(a.path), 0o700)
		os.WriteFile(a.langFile(), b, 0o600)
		reply(w, true)
	})
	api("/api/config", func(w http.ResponseWriter, r *http.Request) {
		var c Config
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&c); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if _, err := decodeECH(c.ECH); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		b, _ := json.MarshalIndent(c, "", "  ")
		os.MkdirAll(filepath.Dir(a.path), 0o700)
		if err := os.WriteFile(a.path, b, 0o600); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		if err := setWG(c.WG); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		a.apply(c)
		a.mu.Lock()
		defer a.mu.Unlock()
		var errs []error
		if a.on {
			errs = append(errs, a.syncRouting())
		}
		errs = append(errs, a.syncEngine())
		if err := errors.Join(errs...); err != nil {
			http.Error(w, tr("Kaydedildi, ama: ")+err.Error(), 500)
			return
		}
		reply(w, "ok")
	})
	api("/api/toggle", func(w http.ResponseWriter, _ *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.on = !a.on
		err := a.syncRouting()
		if err != nil && a.on && !a.cfg.VPN {
			a.on = false // proxy ayarlanamadıysa bağlı sayılmaz
		}
		if err := errors.Join(err, a.syncEngine()); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		reply(w, a.on)
	})
	api("/api/probe", func(w http.ResponseWriter, r *http.Request) {
		host := strings.TrimSpace(r.URL.Query().Get("host"))
		if host == "" || strings.ContainsAny(host, "/: ") {
			http.Error(w, tr("yalnızca alan adı yazın"), 400)
			return
		}
		p, _, _ := a.current()
		ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
		defer cancel()
		reply(w, p.Probe(ctx, host))
	})
	api("/api/tunneltest", func(w http.ResponseWriter, r *http.Request) {
		p, _, _ := a.current()
		if p.Server == nil {
			http.Error(w, tr("önce sunucu ayarlarını kaydedin"), 400)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		start := time.Now()
		c, err := p.Server.Dial(ctx, "1.1.1.1:443")
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		c.Close()
		reply(w, map[string]any{"transport": p.Server.Transport(), "ms": time.Since(start).Milliseconds()})
	})
	api("/api/forget", func(w http.ResponseWriter, _ *http.Request) {
		p, _, _ := a.current()
		p.forget()
		a.saveStrategies()
		reply(w, "ok")
	})
	api("/api/quit", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, "ok")
		a.once.Do(func() { close(a.quit) })
	})
	// Host denetimi: DNS rebinding ile dışarıdan erişimi engeller.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != uiAddr {
			http.Error(w, tr("yetkisiz"), 403)
			return
		}
		m.ServeHTTP(w, r)
	})
}

func main() {
	server := flag.Bool("server", false, tr("tünel sunucusu olarak çalış"))
	listen := flag.String("listen", ":443", tr("sunucu adresi"))
	key := flag.String("key", os.Getenv("OBATRO_KEY"), tr("sunucu anahtarı"))
	noOpen := flag.Bool("no-open", false, tr("arayüzü otomatik açma"))
	echName := flag.String("ech-name", "", tr("sunucu: ECH dış adı (telde görünen ad; varsayılan ")+defaultECHName+")")
	flag.Parse()
	if *server {
		log.Fatal(runServer(*listen, *key, *echName))
	}

	uiL, err := net.Listen("tcp", uiAddr)
	if err != nil { // zaten çalışıyor
		openBrowser("http://" + uiAddr)
		return
	}
	pxL, err := net.Listen("tcp", proxyAddr)
	if err != nil {
		log.Fatal(err)
	}
	recoverProxy(proxyAddr)
	tok := make([]byte, 16)
	rand.Read(tok)
	dir, _ := os.UserConfigDir()
	a := &App{token: hex.EncodeToString(tok), path: filepath.Join(dir, "obatro", "config.json"), quit: make(chan struct{})}
	cfg := defaults
	if b, err := os.ReadFile(a.path); err == nil {
		json.Unmarshal(b, &cfg)
	}
	log.SetOutput(&a.logs)
	log.SetFlags(log.Ltime)
	if b, err := os.ReadFile(a.langFile()); err == nil {
		english.Store(string(b) == "en")
	}
	if err := setWG(cfg.WG); err != nil {
		log.Printf(tr("VPN dosyası uygulanamadı: %v"), err)
	}
	a.apply(cfg)
	if b, err := os.ReadFile(a.strategyFile()); err == nil {
		learned := map[string]string{}
		if json.Unmarshal(b, &learned) == nil {
			a.proxy.importBest(learned)
		}
	}
	go func() {
		for range time.Tick(30 * time.Second) {
			a.saveStrategies()
		}
	}()
	go http.Serve(pxL, a)
	startMobile(func() *Proxy { p, _, _ := a.current(); return p })
	go http.Serve(uiL, a.ui())
	log.Printf(tr("Obatro hazır. Proxy: %s"), proxyAddr)
	if !*noOpen {
		openBrowser("http://" + uiAddr)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case <-sig:
	case <-a.quit:
		time.Sleep(200 * time.Millisecond)
	}
	a.saveStrategies()
	a.mu.Lock()
	a.on = false
	a.syncRouting()
	a.syncEngine()
	a.mu.Unlock()
}
