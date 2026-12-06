//go:build linux

package diameter

import (
	"net"

	"github.com/ishidawataru/sctp"
)

// ppidDiameter is the SCTP payload protocol identifier for Diameter (RFC 6733 §2.1).
const ppidDiameter = 46

// sctpConn writes each Diameter message as one SCTP message with PPID 46.
type sctpConn struct{ *sctp.SCTPConn }

func (c sctpConn) Write(b []byte) (int, error) {
	return c.SCTPWrite(b, &sctp.SndRcvInfo{Stream: 0, PPID: ppidDiameter})
}

type sctpListener struct{ *sctp.SCTPListener }

func (l sctpListener) Accept() (net.Conn, error) {
	c, err := l.AcceptSCTP()
	if err != nil {
		return nil, err
	}
	return sctpConn{c}, nil
}

// listenSCTP accepts multi-homed addresses written as "ip1/ip2:port".
func listenSCTP(addr string) (net.Listener, error) {
	la, err := sctp.ResolveSCTPAddr("sctp", addr)
	if err != nil {
		return nil, err
	}
	ln, err := sctp.ListenSCTPExt("sctp", la, sctp.InitMsg{NumOstreams: 10, MaxInstreams: 10})
	if err != nil {
		return nil, err
	}
	return sctpListener{ln}, nil
}

func dialSCTP(addr string) (net.Conn, error) {
	ra, err := sctp.ResolveSCTPAddr("sctp", addr)
	if err != nil {
		return nil, err
	}
	c, err := sctp.DialSCTPExt("sctp", nil, ra, sctp.InitMsg{NumOstreams: 10, MaxInstreams: 10})
	if err != nil {
		return nil, err
	}
	return sctpConn{c}, nil
}
