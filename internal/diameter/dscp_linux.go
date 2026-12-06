//go:build linux

package diameter

import (
	"crypto/tls"
	"errors"
	"net"
	"syscall"
)

// SetDSCP marks a socket's traffic with a DiffServ code point (RFC 2474),
// setting IP_TOS and IPV6_TCLASS to dscp << 2. It works for TCP, TLS and
// SCTP connections.
func SetDSCP(c net.Conn, dscp int) error {
	if dscp <= 0 {
		return nil
	}
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	sc, ok := c.(syscall.Conn)
	if !ok {
		return errors.New("diameter: connection does not expose its socket")
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) {
		tos := dscp << 2
		e4 := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS, tos)
		e6 := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS, tos)
		if e4 != nil && e6 != nil {
			serr = e4
		}
	}); err != nil {
		return err
	}
	return serr
}

// DSCPOf reads back the traffic class of a socket (for tests and diagnostics).
func DSCPOf(c net.Conn) (int, error) {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	sc, ok := c.(syscall.Conn)
	if !ok {
		return 0, errors.New("diameter: connection does not expose its socket")
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return 0, err
	}
	v, gerr := 0, error(nil)
	if err := rc.Control(func(fd uintptr) {
		v, gerr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS)
		if gerr != nil {
			v, gerr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS)
		}
	}); err != nil {
		return 0, err
	}
	return v >> 2, gerr
}
