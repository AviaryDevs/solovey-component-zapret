package tunprofile

import (
	"encoding/binary"
	"net/netip"
)

// Request identifies one candidate inbound. It does not authorize a device
// or route; the installed broker must attest the actual resource.
type Request struct {
	Tag     string       `json:"tag"`
	Address netip.Prefix `json:"address"`
	MTU     uint32       `json:"mtu"`
	Stack   string       `json:"stack,omitempty"`
}

// LocalTCPAddress identifies the address bound by the pinned kernel stack.
// A zero Stack field retains compatibility with existing gVisor profiles.
func (r Request) LocalTCPAddress() netip.Addr {
	if r.Stack == "system" || r.Stack == "mixed" {
		return r.Address.Addr()
	}
	return netip.Addr{}
}

func (r Request) Valid() bool {
	if r.Tag == "" || len(r.Tag) > 64 || r.MTU < 1280 || r.MTU > 1500 {
		return false
	}
	addr := r.Address.Addr()
	if !addr.IsGlobalUnicast() || addr.Is4In6() {
		return false
	}
	bits := r.Address.Bits()
	if bits <= 0 || addr.Is4() && bits < 24 {
		return false
	}
	switch r.Stack {
	case "", "gvisor":
		return true
	case "system", "mixed":
		next := addr.Next()
		if !next.IsGlobalUnicast() || !r.Address.Contains(next) {
			return false
		}
		if addr.Is4() {
			network := r.Address.Masked().Addr().As4()
			peer := next.As4()
			broadcast := binary.BigEndian.Uint32(network[:]) | ^uint32(0)>>bits
			return binary.BigEndian.Uint32(peer[:]) != broadcast
		}
		return true
	default:
		return false
	}
}
