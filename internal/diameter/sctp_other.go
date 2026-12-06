//go:build !linux

package diameter

import (
	"errors"
	"net"
)

var errNoSCTP = errors.New("diameter: SCTP transport is only supported on Linux")

func listenSCTP(string) (net.Listener, error) { return nil, errNoSCTP }
func dialSCTP(string) (net.Conn, error)       { return nil, errNoSCTP }
