package main

import (
	"context"
	"net"
	"os"
	"strings"
)

// Android'de /etc/resolv.conf yoktur; saf Go çözücüsüne sunucular uygulamadan verilir.
func init() {
	servers := strings.Split(os.Getenv("OBATRO_DNS")+",1.1.1.1,8.8.8.8", ",")
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var c net.Conn
		var err error
		for _, s := range servers {
			if s == "" {
				continue
			}
			if c, err = (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(s, "53")); err == nil {
				break
			}
		}
		return c, err
	}}
}
