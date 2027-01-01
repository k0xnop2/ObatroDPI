package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const firewallRule = "name=Obatro-VPN"

func hidden(name string, args ...string) error {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return c.Run()
}

func startVPN(c Config, current func() *Proxy) (func(), error) {
	own := map[string]bool{} // tünel sunucusu yakalanmaz
	if host, _, err := net.SplitHostPort(c.Server); err == nil {
		ips, _ := net.LookupIP(host)
		for _, ip := range ips {
			own[ip.String()] = true
		}
	}
	if ip, _ := wgIP.Load().(string); ip != "" {
		own[ip] = true // hazır VPN'in kendi trafiği engellenmesin
	}
	nat := &natTable{}
	quic := &quicGate{}
	// Ayarlar burada kopyalanır: okuma döngüsü current() çağırırsa kapanışta kilitlenir.
	rules := quicRules{mode: c.QUIC, direct: strings.Split(c.Direct, ","), tunnel: strings.Split(c.Tunnel, ","),
		server: c.Server != ""}
	ttl := c.TTL
	if ttl < 1 || ttl > 32 {
		ttl = 4
	}
	l, err := net.Listen("tcp", ":"+strconv.Itoa(vpnPort))
	if err != nil {
		return nil, err
	}
	low, high := strconv.Itoa(ownPortLow), strconv.Itoa(ownPortHigh)
	// Öncelik 100: paket motorundan önce görür.
	d, err := openDivert("outbound and !loopback and !impostor and ("+
		"(tcp and (tcp.DstPort == 443 or tcp.DstPort == 80) and (tcp.SrcPort < "+low+" or tcp.SrcPort > "+high+")) or "+
		"(tcp and tcp.SrcPort == "+strconv.Itoa(vpnPort)+") or "+
		"(udp and (udp.DstPort == 53 or udp.DstPort == 443)))", 100)
	if err != nil {
		l.Close()
		return nil, err
	}
	exe, _ := os.Executable()
	hidden("netsh", "advfirewall", "firewall", "delete", "rule", firewallRule)
	if err := hidden("netsh", "advfirewall", "firewall", "add", "rule", firewallRule, "dir=in", "action=allow",
		"protocol=TCP", "localport="+strconv.Itoa(vpnPort), "program="+exe); err != nil {
		log.Printf(tr("Güvenlik duvarı kuralı eklenemedi: %v"), err)
	}
	vpnActive.Store(true)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			a := conn.RemoteAddr().(*net.TCPAddr)
			port, ok := nat.lookup(a.IP, uint16(a.Port))
			if !ok { // yerel ağdan gelen yabancı bağlantı
				conn.Close()
				continue
			}
			go current().Transparent(conn, net.JoinHostPort(a.IP.String(), strconv.Itoa(int(port))))
		}
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65575)
		limit := make(chan struct{}, 256)
		for {
			var a wdAddr
			n, ok := d.read(buf, &a)
			if !ok {
				return
			}
			raw := append([]byte{}, buf[:n]...)
			p, ok := parsePacket(raw)
			if !ok {
				d.write(raw, a)
				continue
			}
			if p.proto == 17 {
				switch {
				case p.dport() == 443 && !own[p.dst().String()] && publicIP(p.dst()):
					// QUIC ya parçalanır ya da düşürülür (tarayıcı TCP'ye döner).
					// Hazır VPN UDP'yi taşımadığı için o açıkken hep düşürülür.
					r := rules
					if wgNet.Load() != nil {
						r.mode = quicBlock
					}
					v := quic.handle(r, fmt.Sprint(p.sport(), p.dst()), p.dst().String(), p.data())
					if !v.drop {
						sendQUICPacket(d, p, a, v, ttl, c.BadSum, quicFragN(c.QUICFragN))
					}
				case p.dport() == 53 && !localName(dnsName(p.data())):
					select {
					case limit <- struct{}{}:
						go func(p packet, a wdAddr) {
							defer func() { <-limit }()
							ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
							defer cancel()
							answer, err := dohExchange(ctx, p.data())
							if err != nil {
								d.write(p.b, a) // DoH yoksa sorgu normal yoldan gider
								return
							}
							a.Flags = a.Flags&^flagOutbound | flagSums
							d.write(udpReply(p, answer), a)
						}(p, a)
					default:
						d.write(raw, a)
					}
				default:
					d.write(raw, a)
				}
				continue
			}
			if nat.redirect(p, own) {
				a.Flags = a.Flags&^flagOutbound | flagSums
				d.write(p.b, a)
				continue
			}
			d.write(raw, a)
		}
	}()
	hidden("ipconfig", "/flushdns")
	log.Print(tr("Yerel VPN açık"))
	return func() {
		vpnActive.Store(false)
		d.shut.Call(d.h, 3)
		<-done
		d.closeP.Call(d.h)
		l.Close()
		hidden("netsh", "advfirewall", "firewall", "delete", "rule", firewallRule)
		log.Print(tr("Yerel VPN kapandı"))
	}, nil
}

func quicFragN(n int) int {
	if n < 2 {
		return 2
	}
	if n > 6 {
		return 6
	}
	return n
}

// sendQUICPacket, karara göre sahte paketi ve (gerekirse parçalanmış) gerçek paketi yazar.
func sendQUICPacket(d *divert, p packet, a wdAddr, v quicVerdict, ttl int, badSum bool, fragN int) {
	fa := a
	fa.Flags |= flagSums
	if v.fake {
		if fake := fakeQUIC(); fake != nil {
			t := ttl
			if badSum {
				t = 0
			}
			for range 4 {
				d.write(p.fake(fake, t, badSum), fa)
			}
		}
	}
	out := p.fake(v.data, 0, false) // aynı başlıklar, yeni veri
	if v.frag {
		if parts := ipFragmentN(out, fragN); parts != nil {
			for i := len(parts) - 1; i >= 0; i-- { // ters sırayla
				d.write(parts[i], fa)
			}
			return
		}
	}
	d.write(out, fa)
}
