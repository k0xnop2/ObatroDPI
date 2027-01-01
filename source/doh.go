package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Şifreli DNS (DoH). Sunuculara IP ile bağlanılır, sistem DNS'i kullanılmaz.
var dohServers = []struct{ addr, host, path string }{
	{"1.1.1.1:443", "cloudflare-dns.com", "/dns-query"},
	{"8.8.8.8:443", "dns.google", "/resolve"},
	{"1.0.0.1:443", "cloudflare-dns.com", "/dns-query"},
	{"8.8.4.4:443", "dns.google", "/resolve"},
}

// Her sunucu için tek istemci: TLS bağlantısı yeniden kullanılır, sorgular hızlanır.
var dohClients = func() (out []*http.Client) {
	for _, s := range dohServers {
		addr, host := s.addr, s.host
		out = append(out, &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			IdleConnTimeout:   time.Minute,
			TLSClientConfig:   &tls.Config{ServerName: host},
			DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
				return ownDial(ctx, n, addr, 3*time.Second)
			},
		}})
	}
	return
}()

type cached struct {
	ips     []string
	expires time.Time
}

var dnsCache sync.Map

// dohLookup, yanıtları 5 dakika önbellekte tutar. Yerel adlar sistem DNS'ine sorulur.
func dohLookup(ctx context.Context, name string) ([]string, error) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if localName(name) {
		return net.DefaultResolver.LookupHost(ctx, name)
	}
	if v, ok := dnsCache.Load(name); ok && time.Now().Before(v.(cached).expires) {
		return v.(cached).ips, nil
	}
	ips, err := resolveDoH(ctx, name)
	if err == nil {
		dnsCache.Store(name, cached{ips, time.Now().Add(5 * time.Minute)})
	}
	return ips, err
}

func localName(name string) bool {
	return !strings.Contains(name, ".") || strings.HasSuffix(name, ".local") ||
		strings.HasSuffix(name, ".lan") || strings.HasSuffix(name, ".home.arpa")
}

func resolveDoH(ctx context.Context, name string) ([]string, error) {
	ips, err := dohQuery(ctx, name, "A", 1)
	if err != nil {
		if v6, e := dohQuery(ctx, name, "AAAA", 28); e == nil {
			return v6, nil
		}
	}
	return ips, err
}

func dohQuery(ctx context.Context, name, kind string, code int) ([]string, error) {
	var last error = errors.New(tr("DNS yanıtı yok: ") + name)
	for i, s := range dohServers {
		req, err := http.NewRequestWithContext(ctx, "GET",
			"https://"+s.host+s.path+"?type="+kind+"&name="+url.QueryEscape(name), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/dns-json")
		resp, err := dohClients[i].Do(req)
		if err != nil {
			last = err
			continue
		}
		var r struct {
			Answer []struct {
				Type int    `json:"type"`
				Data string `json:"data"`
			}
		}
		err = json.NewDecoder(resp.Body).Decode(&r)
		resp.Body.Close()
		if err != nil {
			last = err
			continue
		}
		var ips []string
		for _, a := range r.Answer {
			if a.Type == code {
				ips = append(ips, a.Data)
			}
		}
		if len(ips) > 0 {
			return ips, nil
		}
	}
	return nil, last
}
