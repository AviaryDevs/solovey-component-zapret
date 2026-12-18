package dnspath

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/AviaryDevs/solovey-host/network/intent"
	"github.com/AviaryDevs/solovey-runtime/network/planner"
	"github.com/AviaryDevs/solovey-runtime/network/transportshape"
)

func TestInstalledZapretDNSRequiresFamilyAndEffectiveQUICProfile(t *testing.T) {
	strategies := Coverage{
		Families: []planner.ZapretFamilies{{
			IPv4: planner.ZapretPorts{TCP: []uint16{443}, UDP: []uint16{443}},
			IPv6: planner.ZapretPorts{TCP: []uint16{443}, UDP: []uint16{443}},
		}},
		HandlesQUIC: func(binding int, ipv6 bool, port uint16) bool { return binding == 0 && ipv6 && port == 443 },
	}
	for _, tc := range []struct {
		family              DNSFamily
		ipv6, quic, allowed bool
	}{
		{DNSFamilyIPv4, true, false, true},
		{DNSFamilyIPv4, true, true, false},
		{DNSFamilyIPv6, true, true, true},
		{DNSFamilyIPv6, false, true, false},
		{DNSFamilyIPv6, false, false, false},
		{DNSFamilyFromProfile, true, true, false},
		{DNSFamilyFromProfile, true, false, true},
	} {
		need := DNSPathRequirement{Family: tc.family, Port: 443, QUIC: tc.quic}
		if strategies.handlesDNS(0, tc.ipv6, need) != tc.allowed {
			t.Errorf("incorrect protected DNS coverage for %+v, ipv6=%t", need, tc.ipv6)
		}
	}
}

func TestInstalledZapretPlainUDPIncludesTCPRetry(t *testing.T) {
	need := DNSPathRequirement{Family: DNSFamilyIPv4, Port: 53, PlainUDP: true}
	strategies := Coverage{Families: []planner.ZapretFamilies{{IPv4: planner.ZapretPorts{UDP: []uint16{53}}}}}
	if strategies.handlesDNS(0, false, need) {
		t.Fatal("UDP without TCP retry was admitted")
	}
	strategies.Families[0].IPv4.TCP = []uint16{53}
	if !strategies.handlesDNS(0, false, need) {
		t.Fatal("UDP and same-port TCP retry were not admitted")
	}
	need.QUIC = true
	if strategies.handlesDNS(0, false, need) {
		t.Fatal("ambiguous plain/QUIC request was admitted")
	}
}

func TestInstalledZapretDatagramDNSRequiresItsUDPPort(t *testing.T) {
	const port = 8443
	strategies := Coverage{Families: []planner.ZapretFamilies{{
		IPv4: planner.ZapretPorts{TCP: []uint16{port}},
		IPv6: planner.ZapretPorts{UDP: []uint16{port}},
	}}}
	for _, tc := range []struct {
		name string
		need DNSPathRequirement
		ipv6 bool
		want bool
	}{
		{"TCP is not UDP", DNSPathRequirement{Port: port, Family: DNSFamilyIPv4, DatagramOnly: true}, true, false},
		{"UDP only", DNSPathRequirement{Port: port, Family: DNSFamilyIPv6, DatagramOnly: true}, true, true},
		{"IPv6 disabled", DNSPathRequirement{Port: port, Family: DNSFamilyIPv6, DatagramOnly: true}, false, false},
		{"wrong port", DNSPathRequirement{Port: port + 1, Family: DNSFamilyIPv6, DatagramOnly: true}, true, false},
		{"ambiguous QUIC", DNSPathRequirement{Port: port, Family: DNSFamilyIPv6, DatagramOnly: true, QUIC: true}, true, false},
		{"ambiguous retry", DNSPathRequirement{Port: port, Family: DNSFamilyIPv6, DatagramOnly: true, PlainUDP: true}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := Requirements{Bindings: []Binding{{OutboundRef: "direct"}},
				DNS: map[string][]DNSPathRequirement{"direct": {tc.need}}}
			err := strategies.verifyDNSRequirements(t.Context(), tc.ipv6, input)
			if tc.want && err != nil || !tc.want && (!errors.Is(err, ErrDNSCoverage) || !strings.Contains(err.Error(), "must cover UDP on DNS port")) {
				t.Fatalf("UDP-only admission for %+v: %v", tc.need, err)
			}
		})
	}
}

func TestInstalledZapretDNSCoverageBeyond64UsesExistingScope(t *testing.T) {
	const first, last = 1000, 1064
	strategies := Coverage{Families: []planner.ZapretFamilies{{
		IPv4: planner.ZapretPorts{TCPRanges: []intent.PortInterval{{First: first, Last: last}}},
	}}}
	var needs []DNSPathRequirement
	for port := uint16(first); port <= last; port++ {
		needs = append(needs, DNSPathRequirement{Port: port, Family: DNSFamilyIPv4})
	}
	input := Requirements{
		Bindings: []Binding{{OutboundRef: "direct"}},
		DNS:      map[string][]DNSPathRequirement{"direct": needs},
	}
	if err := strategies.verifyDNSRequirements(t.Context(), false, input); err != nil {
		t.Fatalf("65 covered requirements were rejected: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := strategies.verifyDNSRequirements(ctx, false, input); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled coverage check continued: %v", err)
	}
	for _, tc := range []struct {
		name string
		need DNSPathRequirement
		want string
	}{
		{"adjacent port", DNSPathRequirement{Port: last + 1, Family: DNSFamilyIPv4}, "port 1065"},
		{"other family", DNSPathRequirement{Port: last, Family: DNSFamilyIPv6}, "family 6"},
		{"plain UDP", DNSPathRequirement{Port: last, Family: DNSFamilyIPv4, PlainUDP: true}, "UDP and its TCP retry"},
		{"QUIC", DNSPathRequirement{Port: last, Family: DNSFamilyIPv4, QUIC: true}, "QUIC true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := input
			input.DNS = map[string][]DNSPathRequirement{"direct": append(slices.Clone(needs), tc.need)}
			if err := strategies.verifyDNSRequirements(t.Context(), true, input); !errors.Is(err, ErrDNSCoverage) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("uncovered requirement accepted or misreported: %v", err)
			}
		})
	}

	input.DNS["not-selected"] = needs
	if err := strategies.verifyDNSRequirements(t.Context(), false, input); !errors.Is(err, ErrDNSCoverage) {
		t.Fatalf("unselected outbound was admitted: %v", err)
	}
	delete(input.DNS, "not-selected")
	input.Bindings[0].Outer.Kind = "http"
	if err := strategies.verifyDNSRequirements(t.Context(), false, input); !errors.Is(err, ErrDNSCoverage) {
		t.Fatalf("DNS requirements on a proxy outer socket were admitted: %v", err)
	}
}

func TestInstalledZapretCompactRangesKeepDNSAndProxyScope(t *testing.T) {
	strategies := Coverage{Families: []planner.ZapretFamilies{{
		IPv4: planner.ZapretPorts{TCPRanges: []intent.PortInterval{{First: 40, Last: 500}},
			UDPRanges: []intent.PortInterval{{First: 53, Last: 53}, {First: 400, Last: 450}}},
		IPv6: planner.ZapretPorts{TCPRanges: []intent.PortInterval{{First: 443, Last: 500}}},
	}}}
	plain := DNSPathRequirement{Family: DNSFamilyIPv4, Port: 53, PlainUDP: true}
	quic := DNSPathRequirement{Family: DNSFamilyIPv4, Port: 443, QUIC: true}
	if !strategies.handlesDNS(0, true, plain) || strategies.handlesDNS(0, true, quic) {
		t.Fatal("the compact scope lost TCP-retry coverage or admitted UDP alone as a QUIC strategy")
	}
	strategies.HandlesQUIC = func(binding int, ipv6 bool, port uint16) bool { return binding == 0 && !ipv6 && port == 443 }
	if !strategies.handlesDNS(0, true, quic) {
		t.Fatal("QUIC in the admitted span with actual native action was rejected")
	}
	need := transportshape.OuterSocket{Kind: "http", Family: transportshape.FamilyIPv4, Port: 40}
	if !strategies.handlesOuter(0, true, need) {
		t.Fatal("TCP interval start was omitted")
	}
	need.Family = transportshape.FamilyIPv6
	if strategies.handlesOuter(0, true, need) {
		t.Fatal("accepting IPv4 widened IPv6")
	}
	need.Family, need.Port = transportshape.FamilyIPv4, 501
	if strategies.handlesOuter(0, true, need) {
		t.Fatal("admitting the right endpoint of the interval admitted the next port")
	}
}

func TestInstalledZapretMieruPortCoverageMatchesSelectedTransport(t *testing.T) {
	strategies := Coverage{Families: []planner.ZapretFamilies{{
		IPv4: planner.ZapretPorts{TCPRanges: []intent.PortInterval{{First: 100, Last: 105}}, UDP: []uint16{100, 101, 103}},
		IPv6: planner.ZapretPorts{UDPRanges: []intent.PortInterval{{First: 100, Last: 103}}},
	}}}
	need := transportshape.OuterSocket{Kind: "mieru", Family: transportshape.FamilyIPv4,
		Network: transportshape.OuterTCP, PortRanges: []intent.PortInterval{{First: 100, Last: 103}}}
	if !strategies.handlesOuter(0, true, need) {
		t.Fatal("complete IPv4 TCP coverage was refused")
	}
	need.Network = transportshape.OuterUDP
	if strategies.handlesOuter(0, true, need) {
		t.Fatal("accepted IPv4 UDP with port 102 uncovered")
	}
	need.Family = transportshape.FamilyIPv6
	if !strategies.handlesOuter(0, true, need) || strategies.handlesOuter(0, false, need) {
		t.Fatal("IPv6 UDP coverage ignored the installed IPv6 capability")
	}
	need.Family = transportshape.FamilyFromProfile
	if strategies.handlesOuter(0, true, need) {
		t.Fatal("IPv6 UDP coverage masked the IPv4 gap for a domain endpoint")
	}
	need.PortRanges = []intent.PortInterval{{First: 100, Last: 101}, {First: 103, Last: 103}}
	if !strategies.handlesOuter(0, true, need) {
		t.Fatal("unused gap between configured Mieru ports affected coverage")
	}
}

func TestInstalledZapretOuterCoverageUsesTransportPortAndFamily(t *testing.T) {
	strategies := Coverage{Families: []planner.ZapretFamilies{{
		IPv4: planner.ZapretPorts{TCP: []uint16{3128, 8388}, UDP: []uint16{443, 8388}},
		IPv6: planner.ZapretPorts{UDP: []uint16{443}},
	}}}
	for _, tc := range []struct {
		need       transportshape.OuterSocket
		ipv6, want bool
	}{
		{transportshape.OuterSocket{Kind: "http", Port: 3128, Family: transportshape.FamilyIPv4}, true, true},
		{transportshape.OuterSocket{Kind: "snell", Port: 3128, Family: transportshape.FamilyIPv4}, true, true},
		{transportshape.OuterSocket{Kind: "snell", Port: 443, Family: transportshape.FamilyIPv4}, false, false},
		{transportshape.OuterSocket{Kind: "http", Port: 3128}, true, false},
		{transportshape.OuterSocket{Kind: "http", Port: 443}, false, false},
		{transportshape.OuterSocket{Kind: "hysteria2", Port: 3128}, false, false},
		{transportshape.OuterSocket{Kind: "hysteria2", Port: 443}, true, true},
		{transportshape.OuterSocket{Kind: "hysteria2", Port: 443, Family: transportshape.FamilyIPv6}, false, false},
		{transportshape.OuterSocket{Kind: "selector", Port: 443}, true, false},
		{transportshape.OuterSocket{Kind: "vless", Port: 443, Network: transportshape.OuterTCP}, true, false},
		{transportshape.OuterSocket{Kind: "vless", Port: 443, Network: transportshape.OuterUDP}, true, true},
		{transportshape.OuterSocket{Kind: "tuic", Port: 3128, Family: transportshape.FamilyIPv4}, true, false},
		{transportshape.OuterSocket{Kind: "tuic", Port: 443, Family: transportshape.FamilyIPv6}, true, true},
		{transportshape.OuterSocket{Kind: "naive", Port: 3128, Family: transportshape.FamilyIPv4, Network: transportshape.OuterTCP}, true, true},
		{transportshape.OuterSocket{Kind: "naive", Port: 443, Family: transportshape.FamilyIPv4, Network: transportshape.OuterUDP}, true, true},
		{transportshape.OuterSocket{Kind: "naive", Port: 443, Family: transportshape.FamilyIPv4, Network: transportshape.OuterTCP}, true, false},
		{transportshape.OuterSocket{Kind: "naive", Port: 443, Family: transportshape.FamilyIPv6, Network: transportshape.OuterUDP}, true, false},
		{transportshape.OuterSocket{Kind: "shadowsocks", Port: 3128, Network: transportshape.OuterTCPUDP}, false, false},
		{transportshape.OuterSocket{Kind: "shadowsocks", Port: 443, Network: transportshape.OuterTCPUDP}, false, false},
		{transportshape.OuterSocket{Kind: "shadowsocks", Port: 443, Network: transportshape.OuterUDP}, false, true},
		{transportshape.OuterSocket{Kind: "shadowsocks", Port: 3128, Network: transportshape.OuterUDP}, false, false},
		{transportshape.OuterSocket{Kind: "shadowsocks", Port: 8388, Network: transportshape.OuterTCPUDP}, false, true},
		{transportshape.OuterSocket{Kind: "shadowsocks", Port: 8388, Network: transportshape.OuterTCPUDP}, true, false},
	} {
		if got := strategies.handlesOuter(0, tc.ipv6, tc.need); got != tc.want {
			t.Errorf("outer=%+v ipv6=%t got=%t want=%t", tc.need, tc.ipv6, got, tc.want)
		}
	}
}

func TestInstalledZapretHysteria2HopCoverage(t *testing.T) {
	strategies := Coverage{Families: []planner.ZapretFamilies{{
		IPv4: planner.ZapretPorts{UDPRanges: []intent.PortInterval{{First: 1000, Last: 60000}, {First: 61000, Last: 65535}}},
		IPv6: planner.ZapretPorts{UDP: []uint16{8443, 8444}},
	}}}
	need := transportshape.OuterSocket{Kind: "hysteria2", Family: transportshape.FamilyIPv4,
		PortRanges: []intent.PortInterval{{First: 2000, Last: 55000}, {First: 65534, Last: 65535}}}
	if !strategies.handlesOuter(0, true, need) {
		t.Fatal("complete compact hop coverage was refused")
	}
	need.PortRanges[0].Last = 61001
	if strategies.handlesOuter(0, true, need) {
		t.Fatal("an uncovered port between covered endpoints was admitted")
	}
	need.Family, need.PortRanges = transportshape.FamilyFromProfile, []intent.PortInterval{{First: 8443, Last: 8444}}
	if !strategies.handlesOuter(0, true, need) {
		t.Fatal("complete coverage in both families was refused")
	}
	need.PortRanges[0].Last = 8445
	if strategies.handlesOuter(0, true, need) || !strategies.handlesOuter(0, false, need) {
		t.Fatal("family-less server must cover the hop ranges on both enabled families")
	}
}
