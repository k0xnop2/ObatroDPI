package main

// Gerçek HTTP/3 (RFC 9114) tüneli, quic-go üzerinde.
//   TCP: standart CONNECT
//   UDP: CONNECT-UDP (RFC 9298) + HTTP datagramları (RFC 9297)
// Datagrama sığmayan büyük UDP paketleri akış üzerinden DATAGRAM kapsülü olarak gider.

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	udpPrefix     = "/.well-known/masque/udp/"
	capsuleHeader = "?1"
)

// errRefused: sunucuya ulaşıldı ama isteği kabul etmedi; TCP'ye düşmenin anlamı yok.
var errRefused = trErr("sunucu isteği reddetti")

func quicConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams:            true,
		KeepAlivePeriod:            15 * time.Second,
		MaxIdleTimeout:             45 * time.Second,
		InitialPacketSize:          1350,
		MaxIncomingStreams:         1024,
		InitialStreamReceiveWindow: 2 << 20,
		MaxStreamReceiveWindow:     16 << 20,
		MaxConnectionReceiveWindow: 32 << 20,
	}
}

// istemci: tek QUIC bağlantısı, her hedef için bir akış

type h3Client struct {
	addr   string
	tlsCfg *tls.Config

	mu       sync.Mutex
	tr       *http3.Transport
	cc       *http3.ClientConn
	lastErr  error
	failedAt time.Time
	closed   bool
}

func newH3Client(addr string, tlsCfg *tls.Config) *h3Client {
	c := tlsCfg.Clone()
	c.NextProtos = []string{http3.NextProtoH3}
	return &h3Client{addr: addr, tlsCfg: c, tr: &http3.Transport{EnableDatagrams: true}}
}

func (h *h3Client) conn(ctx context.Context) (*http3.ClientConn, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, trErr("tünel kapatıldı")
	}
	if h.cc != nil && h.cc.Context().Err() == nil {
		return h.cc, nil
	}
	// Aynı anda bekleyen istekler sırayla tekrar zaman aşımına uğramasın.
	if h.lastErr != nil && time.Since(h.failedAt) < 3*time.Second {
		return nil, h.lastErr
	}
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	qc, err := quic.DialAddr(dctx, h.addr, h.tlsCfg, quicConfig())
	if err != nil {
		h.lastErr, h.failedAt = err, time.Now()
		return nil, err
	}
	h.lastErr = nil
	h.cc = h.tr.NewClientConn(qc)
	return h.cc, nil
}

func (h *h3Client) drop(cc *http3.ClientConn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cc == cc && cc != nil {
		cc.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
		h.cc = nil
	}
}

func (h *h3Client) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	if h.cc != nil {
		h.cc.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
		h.cc = nil
	}
}

// open, isteği gönderip 200 yanıtını bekler. Bağlantı ölmüşse bir kez yeniden dener.
func (h *h3Client) open(ctx context.Context, req *http.Request, datagrams bool) (*http3.RequestStream, *http3.ClientConn, error) {
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		cc, err := h.conn(ctx)
		if err != nil {
			return nil, nil, err
		}
		str, err := openStream(ctx, cc, req, datagrams)
		if err == nil {
			return str, cc, nil
		}
		if errors.Is(err, errRefused) {
			return nil, nil, err
		}
		last = err
		var ne net.Error
		timedOut := errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
		if timedOut || cc.Context().Err() != nil {
			h.drop(cc)
		}
	}
	return nil, nil, last
}

func openStream(ctx context.Context, cc *http3.ClientConn, req *http.Request, datagrams bool) (*http3.RequestStream, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if datagrams {
		select {
		case <-cc.ReceivedSettings():
		case <-cc.Context().Done():
			return nil, trErr("bağlantı kapandı")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if s := cc.Settings(); !s.EnableExtendedConnect || !s.EnableDatagrams {
			return nil, fmt.Errorf(tr("%w: CONNECT-UDP desteklenmiyor"), errRefused)
		}
	}
	str, err := cc.OpenRequestStream(ctx)
	if err != nil {
		return nil, err
	}
	abort := func() {
		str.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	}
	deadline, _ := ctx.Deadline()
	str.SetDeadline(deadline)
	if err := str.SendRequestHeader(req); err != nil {
		abort()
		return nil, err
	}
	resp, err := str.ReadResponse()
	if err != nil {
		abort()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		abort()
		return nil, fmt.Errorf("%w (%d)", errRefused, resp.StatusCode)
	}
	str.SetDeadline(time.Time{})
	return str, nil
}

func (h *h3Client) dialTCP(ctx context.Context, key, target string) (net.Conn, error) {
	req := &http.Request{
		Method: http.MethodConnect,
		Host:   target,
		URL:    &url.URL{Host: target},
		Header: http.Header{"Proxy-Authorization": {"Bearer " + key}},
	}
	str, cc, err := h.open(ctx, req, false)
	if err != nil {
		return nil, err
	}
	return &h3Conn{str: str, local: cc.LocalAddr(), remote: cc.RemoteAddr()}, nil
}

// h3Conn, bir CONNECT akışını net.Conn gibi sunar.
type h3Conn struct {
	str           *http3.RequestStream
	local, remote net.Addr
	once          sync.Once
}

func (c *h3Conn) Read(b []byte) (int, error)         { return c.str.Read(b) }
func (c *h3Conn) Write(b []byte) (int, error)        { return c.str.Write(b) }
func (c *h3Conn) CloseWrite() error                  { return c.str.Close() }
func (c *h3Conn) LocalAddr() net.Addr                { return c.local }
func (c *h3Conn) RemoteAddr() net.Addr               { return c.remote }
func (c *h3Conn) SetDeadline(t time.Time) error      { return c.str.SetDeadline(t) }
func (c *h3Conn) SetReadDeadline(t time.Time) error  { return c.str.SetReadDeadline(t) }
func (c *h3Conn) SetWriteDeadline(t time.Time) error { return c.str.SetWriteDeadline(t) }
func (c *h3Conn) Close() error {
	c.once.Do(func() {
		c.str.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		c.str.Close()
	})
	return nil
}

// UDP (CONNECT-UDP)

// datagramStream, hem istemci hem sunucu akışının ortak yüzü.
type datagramStream interface {
	io.ReadWriter
	SendDatagram([]byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
}

// sendUDP, veriyi bağlam kimliği 0 ile gönderir. Aynı anda tek goroutine çağırmalıdır.
func sendUDP(s datagramStream, data []byte) error {
	b := append(make([]byte, 1, len(data)+1), data...)
	err := s.SendDatagram(b)
	var tooLarge *quic.DatagramTooLargeError
	if !errors.As(err, &tooLarge) {
		return err
	}
	var buf bytes.Buffer
	if err := http3.WriteCapsule(&buf, 0, b); err != nil {
		return err
	}
	_, err = s.Write(buf.Bytes())
	return err
}

// receiveUDP, datagram ve kapsül yollarını tek işleve toplar; akış bitince döner.
func receiveUDP(ctx context.Context, s datagramStream, deliver func([]byte)) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	handle := func(b []byte) {
		if len(b) > 1 && b[0] == 0 {
			mu.Lock()
			defer mu.Unlock()
			deliver(b[1:])
		}
	}
	go func() {
		defer cancel()
		p := http3.NewCapsuleParser(s)
		for {
			typ, r, err := p.Next()
			if err != nil {
				return
			}
			if typ != 0 || r.Remaining() > 65536 {
				if r.Discard() != nil {
					return
				}
				continue
			}
			b, err := io.ReadAll(r)
			if err != nil {
				return
			}
			handle(b)
		}
	}()
	for {
		b, err := s.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		handle(b)
	}
}

type datagram interface {
	send([]byte) error
	recv() ([]byte, error)
	Close() error
}

type h3UDP struct {
	str    *http3.RequestStream
	in     chan []byte
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	once   sync.Once
}

func (u *h3UDP) send(d []byte) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	return sendUDP(u.str, d)
}

func (u *h3UDP) recv() ([]byte, error) {
	select {
	case d := <-u.in:
		return d, nil
	case <-u.ctx.Done():
		return nil, io.EOF
	}
}

func (u *h3UDP) Close() error {
	u.once.Do(func() {
		u.cancel()
		u.str.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		u.str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	})
	return nil
}

func (h *h3Client) dialUDP(ctx context.Context, key, target string) (datagram, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	u := &url.URL{
		Scheme:  "https",
		Host:    h.addr,
		Path:    udpPrefix + host + "/" + port + "/",
		RawPath: udpPrefix + strings.ReplaceAll(url.PathEscape(host), ":", "%3A") + "/" + port + "/",
	}
	req := &http.Request{
		Method: http.MethodConnect,
		Proto:  "connect-udp",
		Host:   h.addr,
		URL:    u,
		Header: http.Header{
			"Proxy-Authorization": {"Bearer " + key},
			"Capsule-Protocol":    {capsuleHeader},
		},
	}
	str, _, err := h.open(ctx, req, true)
	if err != nil {
		return nil, err
	}
	c, cancel := context.WithCancel(context.Background())
	d := &h3UDP{str: str, in: make(chan []byte, 512), ctx: c, cancel: cancel}
	go func() {
		defer cancel()
		receiveUDP(c, str, func(b []byte) {
			select {
			case d.in <- append([]byte{}, b...):
			default: // kuyruk dolu: UDP olduğu için düşür
			}
		})
	}()
	return d, nil
}

// sunucu

const decoyPage = "<!doctype html><title>Welcome</title><p>It works.</p>"

func newH3Server(key string, cert tls.Certificate, allowPrivate bool, ech ...tls.EncryptedClientHelloKey) *http3.Server {
	return &http3.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13,
			EncryptedClientHelloKeys: ech},
		QUICConfig:      quicConfig(),
		EnableDatagrams: true,
		Handler:         h3Handler(key, allowPrivate),
	}
}

func h3Handler(key string, allowPrivate bool) http.Handler {
	want := []byte("Bearer " + key)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Anahtarı olmayan ziyaretçi sıradan bir web sunucusu görür.
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Proxy-Authorization")), want) != 1 {
			if r.Method == http.MethodGet && r.URL.Path == "/" {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				io.WriteString(w, decoyPage)
				return
			}
			http.NotFound(w, r)
			return
		}
		switch {
		case r.Method != http.MethodConnect:
			http.NotFound(w, r)
		case r.Proto == "connect-udp":
			serveH3UDP(w, r, allowPrivate)
		default:
			serveH3TCP(w, r, allowPrivate)
		}
	})
}

func accept(w http.ResponseWriter) *http3.Stream {
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
	return w.(http3.HTTPStreamer).HTTPStream()
}

func serveH3TCP(w http.ResponseWriter, r *http.Request, allowPrivate bool) {
	s, err := dialTarget(r.Context(), "tcp", r.Host, allowPrivate)
	if err != nil {
		http.Error(w, tr("hedefe bağlanılamadı"), http.StatusBadGateway)
		return
	}
	defer s.Close()
	rc := http.NewResponseController(w)
	str := accept(w)
	defer r.Body.Close()
	up := make(chan struct{})
	go func() {
		defer close(up)
		if _, err := io.Copy(s, str); err != nil {
			s.Close()
			return
		}
		if t, ok := s.(*net.TCPConn); ok {
			t.CloseWrite()
		}
	}()
	io.Copy(str, s)
	str.Close()
	select {
	case <-up:
	case <-time.After(time.Minute):
		rc.SetReadDeadline(time.Now())
		<-up
	}
}

func serveH3UDP(w http.ResponseWriter, r *http.Request, allowPrivate bool) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, udpPrefix), "/")
	if !strings.HasPrefix(r.URL.Path, udpPrefix) || len(parts) < 2 {
		http.Error(w, tr("geçersiz yol"), http.StatusBadRequest)
		return
	}
	if p, err := strconv.Atoi(parts[1]); err != nil || p < 1 || p > 65535 {
		http.Error(w, tr("geçersiz port"), http.StatusBadRequest)
		return
	}
	s, err := dialTarget(r.Context(), "udp", net.JoinHostPort(parts[0], parts[1]), allowPrivate)
	if err != nil {
		http.Error(w, tr("hedefe bağlanılamadı"), http.StatusBadGateway)
		return
	}
	defer s.Close()
	rc := http.NewResponseController(w)
	w.Header().Set("Capsule-Protocol", capsuleHeader)
	str := accept(w)
	ctx, cancel := context.WithCancel(r.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer s.Close() // istemci gidince aşağıdaki okuma da biter
		receiveUDP(ctx, str, func(b []byte) { s.Write(b) })
	}()
	b := make([]byte, 65535)
	for {
		s.SetReadDeadline(time.Now().Add(90 * time.Second))
		n, err := s.Read(b)
		if err != nil || sendUDP(str, b[:n]) != nil {
			break
		}
	}
	cancel()
	str.Close()
	rc.SetReadDeadline(time.Now())
	<-done
	r.Body.Close()
}
