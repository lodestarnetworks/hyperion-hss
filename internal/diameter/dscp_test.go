//go:build linux

package diameter

import (
	"net"
	"testing"
)

func TestSetDSCP(t *testing.T) {
	for _, network := range []string{"tcp4", "tcp6"} {
		addr := "127.0.0.1:0"
		if network == "tcp6" {
			addr = "[::1]:0"
		}
		ln, err := net.Listen(network, addr)
		if err != nil {
			t.Skipf("%s unavailable: %v", network, err)
		}
		defer ln.Close()
		go func() {
			if c, err := ln.Accept(); err == nil {
				defer c.Close()
				buf := make([]byte, 1)
				_, _ = c.Read(buf)
			}
		}()
		c, err := net.Dial(network, ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if err := SetDSCP(c, 26); err != nil {
			t.Fatalf("%s: %v", network, err)
		}
		if v, err := DSCPOf(c); err != nil || v != 26 {
			t.Fatalf("%s DSCP = %d, %v", network, v, err)
		}
		c.Close()
	}
}
