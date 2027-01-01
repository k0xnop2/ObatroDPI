package main

// Java tarafı TUN tanıtıcısını unix soketinden gönderir; tun2socks onu SOCKS5'e bağlar.

import (
	"log"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/engine"
)

const socksAddr = "127.0.0.1:8883"

func samePackage(c *net.UnixConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	raw.Control(func(fd uintptr) {
		u, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		ok = err == nil && int(u.Uid) == os.Getuid()
	})
	return ok
}

func startMobile(current func() *Proxy) {
	s, err := net.Listen("tcp", socksAddr)
	if err != nil {
		log.Print(err)
		return
	}
	go serveSocks(s, current)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: "@obatro-tun-" + os.Getenv("OBATRO_UI_SECRET"), Net: "unix"})
	if err != nil {
		log.Print(err)
		return
	}
	go func() {
		running := false
		for {
			c, err := l.AcceptUnix()
			if err != nil {
				return
			}
			c.SetDeadline(time.Now().Add(5 * time.Second))
			b, oob := make([]byte, 1), make([]byte, 64)
			n, oobn, _, _, err := c.ReadMsgUnix(b, oob)
			if err != nil || n != 1 || !samePackage(c) {
				c.Close()
				continue
			}
			var fds []int
			if msgs, err := syscall.ParseSocketControlMessage(oob[:oobn]); err == nil && len(msgs) > 0 {
				fds, _ = syscall.ParseUnixRights(&msgs[0])
			}
			if running { // durdurma ya da yeniden başlatma
				engine.Stop()
				running = false
				log.Print(tr("Tam VPN kapandı"))
			}
			if b[0] == 's' && len(fds) == 1 {
				engine.Insert(&engine.Key{Device: "fd://" + strconv.Itoa(fds[0]), MTU: 1500,
					Proxy: "socks5://" + socksAddr, LogLevel: "warn", UDPTimeout: time.Minute})
				engine.Start()
				running = true
				log.Print(tr("Tam VPN açık"))
			}
			c.Close()
		}
	}()
}
