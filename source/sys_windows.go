package main

import (
	"net"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"
)

const ipv6Hops = 4 // IPV6_UNICAST_HOPS

func setTTL(c *net.TCPConn, v int) error {
	a, ok := c.RemoteAddr().(*net.TCPAddr)
	return setSockTTL(c, ok && a.IP.To4() == nil, v)
}

// setSockTTL, bir soketin TTL (IPv6'da atlama sınırı) değerini ayarlar.
func setSockTTL(c syscall.Conn, v6 bool, v int) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	level, opt := syscall.IPPROTO_IP, syscall.IP_TTL
	if v6 {
		level, opt = syscall.IPPROTO_IPV6, ipv6Hops
	}
	var serr error
	err = raw.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(syscall.Handle(fd), level, opt, v)
	})
	if err != nil {
		return err
	}
	return serr
}

const inetKey = `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`

var oldEnable, oldServer string
var proxyOn bool

func reg(args ...string) (string, error) {
	c := exec.Command("reg", args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	b, err := c.Output()
	return string(b), err
}

func regValue(name string) string {
	out, err := reg("query", inetKey, "/v", name)
	if f := strings.Fields(out); err == nil && len(f) > 0 {
		return f[len(f)-1]
	}
	return ""
}

func setSystemProxy(on bool, addr string) error {
	enable, server := "1", addr
	if on {
		if !proxyOn {
			oldEnable, oldServer = regValue("ProxyEnable"), regValue("ProxyServer")
			if oldServer == addr { // önceki oturum düzgün kapanmamış
				oldEnable, oldServer = "0x0", ""
			}
		}
	} else {
		if !proxyOn {
			return nil
		}
		enable, server = "0", oldServer
		if oldEnable == "0x1" {
			enable = "1"
		}
	}
	if server != "" {
		if _, err := reg("add", inetKey, "/v", "ProxyServer", "/t", "REG_SZ", "/d", server, "/f"); err != nil {
			return err
		}
	}
	if _, err := reg("add", inetKey, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", enable, "/f"); err != nil {
		return err
	}
	proxyOn = on
	// Açık uygulamalara ayarın değiştiğini bildir.
	set := syscall.NewLazyDLL("wininet.dll").NewProc("InternetSetOptionW")
	set.Call(0, 39, 0, 0)
	set.Call(0, 37, 0, 0)
	return nil
}

// recoverProxy, önceki oturumdan açık kalmış proxy ayarını kapatır.
func recoverProxy(addr string) {
	if regValue("ProxyServer") == addr && regValue("ProxyEnable") == "0x1" {
		proxyOn, oldEnable, oldServer = true, "0x0", ""
		setSystemProxy(false, addr)
	}
}

func openBrowser(url string) {
	// Edge uygulama penceresi; yoksa varsayılan tarayıcı.
	c := exec.Command("cmd", "/c", "start", "", "msedge", "--app="+url)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if c.Run() != nil {
		exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	}
}

var wsSend = syscall.NewLazyDLL("ws2_32.dll").NewProc("send")

// sendOOB, son baytı TCP "acil veri" olarak gönderir.
func sendOOB(c *net.TCPConn, b []byte) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var sendErr error
	if err := raw.Control(func(fd uintptr) {
		r, _, e := wsSend.Call(fd, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 1) // MSG_OOB
		if int32(r) != int32(len(b)) {
			sendErr = e
		}
	}); err != nil {
		return err
	}
	return sendErr
}
