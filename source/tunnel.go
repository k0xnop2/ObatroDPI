package main

// Tünel: HTTP/3 (h3.go) ve yedek olarak TLS 1.3 üzerinden TCP tüneli.
// TCP çerçevesi: [veri boyu:2][dolgu boyu:2][veri][dolgu]

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

const maxData = 16000

type framed struct {
	net.Conn
	mu   sync.Mutex
	rest []byte
	stop chan struct{}
	once sync.Once
}

func newFramed(c net.Conn) *framed { return &framed{Conn: c, stop: make(chan struct{})} }

func (f *framed) frame(data []byte) error {
	pad := mrand.IntN(256)
	if len(data) < 1000 {
		pad += mrand.IntN(600)
	}
	b := make([]byte, 4+len(data)+pad)
	binary.BigEndian.PutUint16(b, uint16(len(data)))
	binary.BigEndian.PutUint16(b[2:], uint16(pad))
	copy(b[4:], data)
	f.mu.Lock()
	defer f.mu.Unlock()
	_, err := f.Conn.Write(b)
	return err
}

func (f *framed) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		k := min(len(p), maxData)
		if err := f.frame(p[:k]); err != nil {
			return n, err
		}
		n, p = n+k, p[k:]
	}
	return n, nil
}

// CloseWrite, TLS kapanış uyarısıyla yalnızca gönderme yönünü kapatır.
func (f *framed) CloseWrite() error {
	if cw, ok := f.Conn.(interface{ CloseWrite() error }); ok {
		f.mu.Lock()
		defer f.mu.Unlock()
		return cw.CloseWrite()
	}
	return f.Close()
}

// next, tek bir çerçevenin verisini döndürür (örtü çerçevesinde boş).
func (f *framed) next() ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(f.Conn, h[:]); err != nil {
		return nil, err
	}
	n, pad := int(binary.BigEndian.Uint16(h[:])), int(binary.BigEndian.Uint16(h[2:]))
	b := make([]byte, n+pad)
	if _, err := io.ReadFull(f.Conn, b); err != nil {
		return nil, err
	}
	return b[:n], nil
}

func (f *framed) send(d []byte) error   { return f.frame(d) }
func (f *framed) recv() ([]byte, error) { return f.next() }

func (f *framed) Read(p []byte) (int, error) {
	for len(f.rest) == 0 {
		b, err := f.next()
		if err != nil {
			return 0, err
		}
		f.rest = b
	}
	n := copy(p, f.rest)
	f.rest = f.rest[n:]
	return n, nil
}

// chaff, bağlantı açıkken ara ara boş (yalnızca dolgu) çerçeve gönderir.
func (f *framed) chaff() {
	for {
		select {
		case <-f.stop:
			return
		case <-time.After(time.Duration(2000+mrand.IntN(6000)) * time.Millisecond):
			if f.frame(nil) != nil {
				return
			}
		}
	}
}

func (f *framed) Close() error {
	f.once.Do(func() { close(f.stop) })
	return f.Conn.Close()
}

// TunnelClient, HTTP/3'ü dener; "auto" modunda UDP engelliyse TCP'ye düşer.
type TunnelClient struct {
	Addr, Key, Fingerprint string
	Chaff                  bool
	Mode                   string // "auto" (boş), "h3", "tcp"
	SNI                    string // boşsa sunucu adresi; sertifika zaten parmak iziyle doğrulanır
	ECH                    string // sunucunun ECHConfigList'i (base64); doluysa gerçek ECH

	mu     sync.Mutex
	h3c    *h3Client
	h3Down time.Time
	last   string
	closed bool
}

func (t *TunnelClient) tlsConfig() *tls.Config {
	want := strings.ToLower(strings.ReplaceAll(t.Fingerprint, ":", ""))
	name := t.SNI
	ech, _ := decodeECH(t.ECH) // geçersizse Dial reddeder
	if ech != nil && name == "" {
		name = echInnerName
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: name,
		// ECH reddedilirse Go dış adın sertifikasını sistem kökleriyle doğrular:
		// kendinden imzalı sunucumuzda el sıkışma başarısız olur, açık metne düşülmez.
		EncryptedClientHelloConfigList: ech,
		InsecureSkipVerify:             true, // sertifika aşağıda parmak iziyle doğrulanıyor
		VerifyConnection: func(cs tls.ConnectionState) error {
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if hex.EncodeToString(sum[:]) != want {
				return errors.New("sunucu parmak izi uyuşmuyor")
			}
			return nil
		},
	}
}

// h3 kullanılmayacaksa nil döner.
func (t *TunnelClient) h3() *h3Client {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.Mode == "tcp" || (t.Mode != "h3" && time.Now().Before(t.h3Down)) {
		return nil
	}
	if t.h3c == nil {
		t.h3c = newH3Client(t.Addr, t.tlsConfig())
	}
	return t.h3c
}

func (t *TunnelClient) used(transport string) {
	t.mu.Lock()
	t.last = transport
	t.mu.Unlock()
}

// Transport, son başarılı bağlantının taşıyıcısını döndürür.
func (t *TunnelClient) Transport() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.last
}

// fallback, HTTP/3 hatasından sonra TCP denenip denenmeyeceğine karar verir.
func (t *TunnelClient) fallback(err error) bool {
	if t.Mode == "h3" || errors.Is(err, errRefused) {
		return false
	}
	t.mu.Lock()
	t.h3Down = time.Now().Add(time.Minute)
	t.mu.Unlock()
	log.Printf("HTTP/3 kurulamadı, TCP tüneli kullanılıyor: %v", err)
	return true
}

func (t *TunnelClient) Close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	if t.h3c != nil {
		t.h3c.Close()
	}
}

func (t *TunnelClient) Dial(ctx context.Context, target string) (net.Conn, error) {
	if _, err := decodeECH(t.ECH); err != nil {
		return nil, err
	}
	if h := t.h3(); h != nil {
		c, err := h.dialTCP(ctx, t.Key, target)
		if err == nil {
			t.used("HTTP/3")
			return c, nil
		}
		if !t.fallback(err) {
			return nil, err
		}
	} else if t.Mode == "h3" {
		return nil, errors.New("tünel kapatıldı")
	}
	f, err := t.dialFramed(ctx, target)
	if err != nil {
		return nil, err
	}
	t.used("TCP")
	return f, nil
}

func (t *TunnelClient) DialUDP(ctx context.Context, target string) (datagram, error) {
	if _, err := decodeECH(t.ECH); err != nil {
		return nil, err
	}
	if h := t.h3(); h != nil {
		d, err := h.dialUDP(ctx, t.Key, target)
		if err == nil {
			t.used("HTTP/3")
			return d, nil
		}
		if !t.fallback(err) {
			return nil, err
		}
	} else if t.Mode == "h3" {
		return nil, errors.New("tünel kapatıldı")
	}
	f, err := t.dialFramed(ctx, "udp:"+target)
	if err != nil {
		return nil, err
	}
	t.used("TCP")
	return f, nil
}

func (t *TunnelClient) dialFramed(ctx context.Context, target string) (*framed, error) {
	raw, err := ownDial(ctx, "tcp", t.Addr, 8*time.Second)
	if err != nil {
		return nil, err
	}
	// TCP tünelinin ClientHello'su Chrome'unkine benzer (ECH ayarlı değilse GREASE ECH).
	cfg := t.tlsConfig()
	name := cfg.ServerName
	if name == "" {
		name, _, _ = net.SplitHostPort(t.Addr)
	}
	verify := cfg.VerifyConnection
	c := utls.UClient(raw, &utls.Config{ServerName: name, MinVersion: utls.VersionTLS13, InsecureSkipVerify: true,
		EncryptedClientHelloConfigList: cfg.EncryptedClientHelloConfigList,
		VerifyConnection: func(cs utls.ConnectionState) error {
			return verify(tls.ConnectionState{PeerCertificates: cs.PeerCertificates})
		}}, utls.HelloChrome_Auto)
	raw.SetDeadline(time.Now().Add(8 * time.Second))
	if err := c.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	f := newFramed(c)
	c.SetDeadline(time.Now().Add(10 * time.Second))
	ok := make([]byte, 2)
	if err = f.frame([]byte(t.Key + "\n" + target)); err == nil {
		_, err = io.ReadFull(f, ok)
	}
	if err != nil || string(ok) != "OK" {
		f.Close()
		return nil, errors.New("tünel bağlantısı reddedildi")
	}
	c.SetDeadline(time.Time{})
	if t.Chaff {
		go f.chaff()
	}
	return f, nil
}

// İnternette yönlendirilmeyen, IsPrivate'ın kapsamadığı bloklar.
var reserved = func() (out []*net.IPNet) {
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4"} {
		_, n, _ := net.ParseCIDR(s)
		out = append(out, n)
	}
	return
}()

func publicIP(ip net.IP) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, n := range reserved {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

// dialTarget, sunucunun iç ağına erişimi engeller ve denetlenen IP'ye bağlanır.
func dialTarget(ctx context.Context, network, target string, allowPrivate bool) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	err = errors.New("izin verilen adres yok")
	for _, ip := range ips {
		if !allowPrivate && !publicIP(ip) {
			continue
		}
		var c net.Conn
		if c, err = (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port)); err == nil {
			return c, nil
		}
	}
	return nil, err
}

func serveTunnel(l net.Listener, key string, allowPrivate bool) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go func() {
			f := newFramed(c)
			defer f.Close()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			buf := make([]byte, maxData)
			n, err := f.Read(buf)
			if err != nil {
				return
			}
			got, target, _ := strings.Cut(string(buf[:n]), "\n")
			if subtle.ConstantTimeCompare([]byte(got), []byte(key)) != 1 {
				return
			}
			network := "tcp"
			if t, ok := strings.CutPrefix(target, "udp:"); ok {
				network, target = "udp", t
			}
			s, err := dialTarget(context.Background(), network, target, allowPrivate)
			if err != nil {
				return
			}
			defer s.Close()
			if f.frame([]byte("OK")) != nil {
				return
			}
			c.SetDeadline(time.Time{})
			if network == "udp" {
				relayUDP(f, s)
				return
			}
			pipe(f, s, f)
		}()
	}
}

// relayUDP, her çerçeveyi bir UDP datagramı olarak aktarır.
func relayUDP(f *framed, s net.Conn) {
	go func() {
		defer f.Close()
		b := make([]byte, 65535)
		for {
			s.SetReadDeadline(time.Now().Add(90 * time.Second))
			n, err := s.Read(b)
			if err != nil {
				return
			}
			if n <= maxData && f.frame(b[:n]) != nil {
				return
			}
		}
	}()
	for {
		d, err := f.next()
		if err != nil {
			return
		}
		if len(d) > 0 {
			s.Write(d)
		}
	}
}

// loadCert, sertifikayı dosyadan okur; yoksa üretip kaydeder.
func loadCert(path string) (tls.Certificate, string, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			return tls.Certificate{}, "", e
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()),
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(5, 0, 0)}
		der, e := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
		if e != nil {
			return tls.Certificate{}, "", e
		}
		kb, e := x509.MarshalECPrivateKey(k)
		if e != nil {
			return tls.Certificate{}, "", e
		}
		data = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})...)
		err = os.WriteFile(path, data, 0o600)
	}
	if err != nil {
		return tls.Certificate{}, "", err
	}
	cert, err := tls.X509KeyPair(data, data)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	sum := sha256.Sum256(cert.Certificate[0])
	return cert, hex.EncodeToString(sum[:]), nil
}

func runServer(listen, key, echName string) error {
	if len(key) < 16 {
		return errors.New("-key en az 16 karakter olmalı")
	}
	cert, fp, err := loadCert("obatro-server.pem")
	if err != nil {
		return err
	}
	ech, err := loadECH("obatro-ech.json", echName)
	if err != nil {
		return err
	}
	l, err := tls.Listen("tcp", listen, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13,
		EncryptedClientHelloKeys: ech.keys()})
	if err != nil {
		return err
	}
	ua, err := net.ResolveUDPAddr("udp", listen)
	if err != nil {
		return err
	}
	ul, err := net.ListenUDP("udp", ua)
	if err != nil {
		return err
	}
	go func() { log.Fatal(newH3Server(key, cert, false, ech.keys()...).Serve(ul)) }()
	log.Printf("Tünel sunucusu %s üzerinde (HTTP/3 udp, TLS tcp). Parmak izi: %s", listen, fp)
	log.Printf("ECH (dış ad %s): %s", ech.Name, ech.code())
	return serveTunnel(l, key, false)
}
