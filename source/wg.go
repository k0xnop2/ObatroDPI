package main

// Hazır VPN desteği: WireGuard .conf dosyası kullanıcı alanında çalıştırılır
// (yönetici hakkı ya da kendi sunucun gerekmez); giden bağlantılar oradan geçer.

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type wgConfig struct {
	uapi      string
	addrs     []netip.Addr
	dns       []netip.Addr
	endpoint  string // host:port
	mtu       int
	peerCount int
}

func parseWG(text string) (*wgConfig, error) {
	c := &wgConfig{mtu: 1280}
	var private, public, shared string
	for _, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		if strings.TrimSpace(line) == "[Peer]" {
			c.peerCount++
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch k {
		case "privatekey", "publickey", "presharedkey":
			raw, err := base64.StdEncoding.DecodeString(v)
			if err != nil || len(raw) != 32 {
				return nil, fmt.Errorf("geçersiz %s", k)
			}
			h := hex.EncodeToString(raw)
			switch k {
			case "privatekey":
				private = h
			case "publickey":
				public = h
			default:
				shared = h
			}
		case "address", "dns":
			for _, s := range strings.Split(v, ",") {
				s, _, _ = strings.Cut(strings.TrimSpace(s), "/")
				a, err := netip.ParseAddr(s)
				if err != nil {
					continue
				}
				if k == "address" {
					c.addrs = append(c.addrs, a)
				} else {
					c.dns = append(c.dns, a)
				}
			}
		case "endpoint":
			c.endpoint = v
		case "mtu":
			fmt.Sscan(v, &c.mtu)
		}
	}
	if private == "" || public == "" || c.endpoint == "" || len(c.addrs) == 0 || c.peerCount != 1 {
		return nil, errors.New("WireGuard dosyası eksik: PrivateKey, Address, PublicKey, Endpoint ve tek [Peer] gerekli")
	}
	if len(c.dns) == 0 {
		c.dns = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	c.uapi = "private_key=" + private + "\npublic_key=" + public + "\n"
	if shared != "" {
		c.uapi += "preshared_key=" + shared + "\n"
	}
	c.uapi += "allowed_ip=0.0.0.0/0\nallowed_ip=::/0\npersistent_keepalive_interval=25\n"
	return c, nil
}

var (
	wgNet  atomic.Pointer[netstack.Net]
	wgMu   sync.Mutex
	wgDev  *device.Device
	wgText string
	wgIP   atomic.Value // uç noktanın IP'si (string)
)

// setWG, ayarı uygular; boş metin VPN'i kapatır. Hata olursa eskisi korunur.
func setWG(text string) error {
	wgMu.Lock()
	defer wgMu.Unlock()
	if text == wgText {
		return nil
	}
	var dev *device.Device
	var tnet *netstack.Net
	if strings.TrimSpace(text) != "" {
		c, err := parseWG(text)
		if err != nil {
			return err
		}
		ua, err := net.ResolveUDPAddr("udp", c.endpoint)
		if err != nil {
			return err
		}
		tun, n, err := netstack.CreateNetTUN(c.addrs, c.dns, c.mtu)
		if err != nil {
			return err
		}
		dev = device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "vpn: "))
		if err := dev.IpcSet(c.uapi + "endpoint=" + ua.String() + "\n"); err != nil {
			dev.Close()
			return err
		}
		if err := dev.Up(); err != nil {
			dev.Close()
			return err
		}
		tnet = n
		wgIP.Store(ua.IP.String())
	}
	wgNet.Store(tnet)
	if wgDev != nil {
		wgDev.Close()
	}
	wgDev, wgText = dev, text
	return nil
}

type bypassKey struct{}

// bypassVPN: "doğrudan" listesindeki siteler (banka, devlet) kendi hattından çıkar.
func bypassVPN(ctx context.Context) context.Context {
	return context.WithValue(ctx, bypassKey{}, true)
}
