//go:build !windows

package main

import (
	"net"
	"syscall"
)

const ipv6Hops = syscall.IPV6_UNICAST_HOPS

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
		serr = syscall.SetsockoptInt(int(fd), level, opt, v)
	})
	if err != nil {
		return err
	}
	return serr
}

// sendOOB, son baytı TCP "acil veri" olarak gönderir.
func sendOOB(c *net.TCPConn, b []byte) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var sendErr error
	err = raw.Write(func(fd uintptr) bool {
		_, sendErr = syscall.SendmsgN(int(fd), b, nil, nil, syscall.MSG_OOB)
		return sendErr != syscall.EAGAIN
	})
	if err != nil {
		return err
	}
	return sendErr
}
