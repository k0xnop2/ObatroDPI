package main

// SOCKS5 sunucusu: Android'de TUN'dan gelen TCP ve UDP trafiği buraya gelir.

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync"
	"syscall"
	"time"
)

func readAddr(r io.Reader, atyp byte) (string, error) {
	n := map[byte]int{1: 4, 4: 16}[atyp]
	if atyp == 3 {
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", err
		}
		n = int(l[0])
	}
	if n == 0 {
		return "", io.ErrUnexpectedEOF
	}
	b := make([]byte, n+2)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	host := string(b[:n])
	if atyp != 3 {
		host = net.IP(b[:n]).String()
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(b[n:])))), nil
}

func serveSocks(l net.Listener, current func() *Proxy) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go socksConn(c, current())
	}
}

func socksConn(c net.Conn, p *Proxy) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	h := make([]byte, 262)
	if _, err := io.ReadFull(c, h[:2]); err != nil || h[0] != 5 {
		return
	}
	if _, err := io.ReadFull(c, h[:int(h[1])]); err != nil {
		return
	}
	c.Write([]byte{5, 0})
	if _, err := io.ReadFull(c, h[:4]); err != nil {
		return
	}
	cmd := h[1]
	dst, err := readAddr(c, h[3])
	if err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	ok := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}
	switch cmd {
	case 1:
		c.Write(ok)
		if _, port, _ := net.SplitHostPort(dst); port == "443" || port == "80" {
			p.Transparent(c, dst)
			return
		}
		s, err := ownDial(context.Background(), "tcp", dst, 8*time.Second)
		if err != nil {
			return
		}
		defer s.Close()
		pipe(c, s, c)
	case 3:
		u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return
		}
		defer u.Close()
		binary.BigEndian.PutUint16(ok[8:], uint16(u.LocalAddr().(*net.UDPAddr).Port))
		c.Write(ok)
		go func() { io.Copy(io.Discard, c); u.Close() }() // TCP kapanınca ilişki biter
		socksUDP(u, p)
	}
}

type directUDP struct{ net.Conn }

func (d directUDP) send(b []byte) error { _, err := d.Write(b); return err }
func (d directUDP) recv() ([]byte, error) {
	b := make([]byte, 65535)
	d.SetReadDeadline(time.Now().Add(2 * time.Minute))
	n, err := d.Read(b)
	return b[:n], err
}

func socksUDP(u *net.UDPConn, p *Proxy) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	flows := map[string]chan []byte{} // hedef -> giden kuyruk
	buf := make([]byte, 65535)
	for {
		n, from, err := u.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 10 || buf[2] != 0 {
			continue
		}
		rest := &sliceReader{b: buf[4:n]}
		dst, err := readAddr(rest, buf[3])
		if err != nil {
			continue
		}
		head := append([]byte{}, buf[:n-len(rest.b)]...) // yanıtlar aynı başlıkla döner
		data := append([]byte{}, rest.b...)
		reply := func(b []byte) { u.WriteToUDP(append(append([]byte{}, head...), b...), from) }
		_, port, _ := net.SplitHostPort(dst)
		// QUIC engelliyse (ya da hazır VPN açıksa) düşürülür: uygulama TCP'ye döner.
		if port == "443" && (p.QUIC == "" || p.QUIC == quicBlock || wgNet.Load() != nil) {
			continue
		}
		switch port {
		case "53":
			go func() {
				qctx, done := context.WithTimeout(ctx, 4*time.Second)
				defer done()
				if a, err := dohExchange(qctx, data); err == nil {
					reply(a)
				}
			}()
		default:
			q := flows[dst]
			if q == nil {
				q = make(chan []byte, 256)
				flows[dst] = q
				go udpFlowTo(ctx, p, dst, q, reply)
			}
			select {
			case q <- data:
			default:
			}
		}
	}
}

type sliceReader struct{ b []byte }

func (s *sliceReader) Read(p []byte) (int, error) {
	if len(s.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.b)
	s.b = s.b[n:]
	return n, nil
}

func udpFlowTo(ctx context.Context, p *Proxy, dst string, q chan []byte, reply func([]byte)) {
	var d datagram
	_, port, _ := net.SplitHostPort(dst)
	quic := port == "443" // tünele değil, parçalanarak doğrudan gider
	n, _ := strconv.Atoi(port)
	if !quic && p.Server != nil && p.UDPTunnel && (!p.Shield || voicePort(n)) {
		if t, err := p.Server.DialUDP(ctx, dst); err == nil {
			d = t
		}
	}
	if d == nil {
		c, err := ownDial(ctx, "udp", dst, 8*time.Second)
		if err != nil {
			return
		}
		d = directUDP{c}
	}
	defer d.Close()
	send := d.send
	if c, ok := d.(directUDP); ok && quic {
		send = func(b []byte) error { return p.sendQUIC(c.Conn, dst, b) }
	}
	go func() {
		for {
			b, err := d.recv()
			if err != nil {
				return
			}
			if len(b) > 0 {
				reply(b)
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case b := <-q:
			send(b)
		}
	}
}

var mobileQUIC quicGate

// sendQUIC, bir QUIC datagramını ayarlı yönteme göre gönderir.
func (p *Proxy) sendQUIC(c net.Conn, dst string, b []byte) error {
	host, _, _ := net.SplitHostPort(dst)
	r := quicRules{mode: p.QUIC, direct: p.Direct, tunnel: p.Tunnel, server: p.Server != nil}
	v := mobileQUIC.handle(r, c.LocalAddr().String()+">"+dst, host, b)
	if v.drop {
		return nil
	}
	if v.fake { // IP parçalama ham soket ister; Android'de yalnızca sahte paket ve bölme
		sendFakeQUIC(c, p.TTL)
	}
	_, err := c.Write(v.data)
	return err
}

var fakeQUIC = sync.OnceValue(func() []byte { return fakeInitial("www.microsoft.com") })

// sendFakeQUIC, soketin TTL'ini geçici düşürüp sahte Initial gönderir.
func sendFakeQUIC(c net.Conn, ttl int) {
	sc, ok := c.(syscall.Conn)
	a, isUDP := c.RemoteAddr().(*net.UDPAddr)
	fake := fakeQUIC()
	if !ok || !isUDP || fake == nil {
		return
	}
	if ttl < 1 || ttl > 32 {
		ttl = 4
	}
	v6 := a.IP.To4() == nil
	if setSockTTL(sc, v6, ttl) != nil {
		return // TTL ayarlanamadıysa sahte paket sunucuya ulaşır: gönderme
	}
	for range 4 {
		c.Write(fake)
	}
	setSockTTL(sc, v6, 64)
}
