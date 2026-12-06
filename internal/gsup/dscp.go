package gsup

import (
	"net"

	"lodestarnetworks.co.uk/hyperion/internal/diameter"
)

func setDSCP(nc net.Conn, dscp int) {
	if dscp > 0 {
		_ = diameter.SetDSCP(nc, dscp)
	}
}
