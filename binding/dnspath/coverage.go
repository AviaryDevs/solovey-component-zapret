package dnspath

import (
	"context"
	"errors"
	"fmt"

	"github.com/AviaryDevs/solovey-host/network/intent"
	"github.com/AviaryDevs/solovey-runtime/network/planner"
	"github.com/AviaryDevs/solovey-runtime/network/transportshape"
)

// Coverage describes the packet ranges and effective QUIC actions of the
// ordered strategies chosen by the caller. It does not grant access to them.
type Coverage struct {
	Families    []planner.ZapretFamilies
	HandlesQUIC func(binding int, ipv6 bool, port uint16) bool
}

type Binding struct {
	OutboundRef string
	Outer       transportshape.OuterSocket
}

type Requirements struct {
	Bindings []Binding
	DNS      map[string][]DNSPathRequirement
}

// Verify checks the coverage of each selected strategy without creating any
// packet path. The caller owns the installed profile and delegates IPv6.
func (s Coverage) Verify(ctx context.Context, ipv6 bool, input Requirements) error {
	if len(s.Families) != len(input.Bindings) {
		return errors.New("installed Zapret did not resolve all packet scopes")
	}
	for i, request := range input.Bindings {
		if s.Families[i].RequiresIPv6 && !ipv6 {
			return fmt.Errorf("strategy for outbound %q requires IPv6 in the installed Zapret profile", request.OutboundRef)
		}
		if request.Outer.Kind != "" && !s.handlesOuter(i, ipv6, request.Outer) {
			if len(request.Outer.PortRanges) != 0 {
				if request.Outer.Kind == "mieru" {
					return ErrMieruPortScope
				}
				return ErrUDPHopScope
			}
			return fmt.Errorf("%w: %s %s outer port %d, family %d", ErrOuterScope,
				request.Outer.Kind, request.Outer.Transports(), request.Outer.Port, request.Outer.Family)
		}
	}
	return s.verifyDNSRequirements(ctx, ipv6, input)
}

var ErrDNSCoverage = errors.New("protected DNS scope is invalid")

func (s Coverage) verifyDNSRequirements(ctx context.Context, ipv6 bool, input Requirements) error {
	if len(input.DNS) == 0 {
		return nil
	}
	used := 0
	for i, request := range input.Bindings {
		requirements, ok := input.DNS[request.OutboundRef]
		if !ok {
			continue
		}
		used++
		if request.Outer.Kind != "" || len(requirements) == 0 {
			return fmt.Errorf("%w: outbound %q must be a selected Direct with nonempty packet requirements", ErrDNSCoverage, request.OutboundRef)
		}
		// Coverage checks do not add rules, queues or descriptors to the selected path.
		for _, need := range requirements {
			if err := ctx.Err(); err != nil {
				return err
			}
			if !s.handlesDNS(i, ipv6, need) {
				if need.DatagramOnly {
					return fmt.Errorf("%w: strategy for Direct %q must cover UDP on DNS port %d, family %d", ErrDNSCoverage, request.OutboundRef, need.Port, need.Family)
				}
				if need.PlainUDP {
					return fmt.Errorf("%w: strategy for Direct %q must cover UDP and its TCP retry on DNS port %d, family %d", ErrDNSCoverage, request.OutboundRef, need.Port, need.Family)
				}
				return fmt.Errorf("%w: strategy for Direct %q does not cover port %d, family %d (QUIC %t)", ErrDNSCoverage, request.OutboundRef, need.Port, need.Family, need.QUIC)
			}
		}
	}
	if len(input.DNS) != used {
		return fmt.Errorf("%w: DNS requirements must refer to a selected Direct", ErrDNSCoverage)
	}
	return nil
}

func (s Coverage) handlesDNS(binding int, ipv6 bool, need DNSPathRequirement) bool {
	if need.Port == 0 || need.QUIC && need.PlainUDP || need.DatagramOnly && (need.QUIC || need.PlainUDP) {
		return false
	}
	covered := func(v6 bool) bool {
		ports := s.Families[binding].IPv4
		if v6 {
			ports = s.Families[binding].IPv6
		}
		udp := ports.Contains(intent.PacketProtocolUDP, need.Port)
		if need.DatagramOnly {
			return udp
		}
		if need.QUIC {
			return udp && s.HandlesQUIC != nil && s.HandlesQUIC(binding, v6, need.Port)
		}
		return ports.Contains(intent.PacketProtocolTCP, need.Port) && (!need.PlainUDP || udp)
	}
	return coversFamily(transportshape.IPFamily(need.Family), ipv6, covered)
}

var (
	ErrOuterScope     = errors.New("selected Zapret strategy does not cover the proxy's outer transport")
	ErrUDPHopScope    = fmt.Errorf("%w: strategy must cover all configured UDP hops in each selected IP family", ErrOuterScope)
	ErrMieruPortScope = fmt.Errorf("%w: strategy must cover every configured Mieru port for its selected transport and IP families", ErrOuterScope)
)

func (s Coverage) handlesOuter(binding int, ipv6 bool, need transportshape.OuterSocket) bool {
	if !need.Valid() || need.Kind == "" {
		return false
	}
	return coversFamily(need.Family, ipv6, func(v6 bool) bool {
		ports := s.Families[binding].IPv4
		if v6 {
			ports = s.Families[binding].IPv6
		}
		covered := func(protocol intent.PacketProtocol) bool {
			if len(need.PortRanges) != 0 {
				return ports.Covers(protocol, need.PortRanges)
			}
			return ports.Contains(protocol, need.Port)
		}
		switch need.Transports() {
		case transportshape.OuterTCP:
			return covered(intent.PacketProtocolTCP)
		case transportshape.OuterUDP:
			return covered(intent.PacketProtocolUDP)
		case transportshape.OuterTCPUDP:
			return covered(intent.PacketProtocolTCP) && covered(intent.PacketProtocolUDP)
		default:
			return false
		}
	})
}

func coversFamily(family transportshape.IPFamily, ipv6 bool, covered func(bool) bool) bool {
	switch family {
	case transportshape.FamilyFromProfile:
		return covered(false) && (!ipv6 || covered(true))
	case transportshape.FamilyIPv4:
		return covered(false)
	case transportshape.FamilyIPv6:
		return ipv6 && covered(true)
	default:
		return false
	}
}
