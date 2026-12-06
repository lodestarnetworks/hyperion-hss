//go:build !linux

package diameter

import (
	"errors"
	"net"
)

// SetDSCP is only implemented on Linux.
func SetDSCP(c net.Conn, dscp int) error { return nil }

// DSCPOf is only implemented on Linux.
func DSCPOf(c net.Conn) (int, error) {
	return 0, errors.New("diameter: DSCP is only supported on Linux")
}
