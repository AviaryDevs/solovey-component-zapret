package dnspath

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/netip"

	"github.com/AviaryDevs/solovey-runtime/config/diagnostics"
	"github.com/AviaryDevs/solovey-runtime/config/dnssections"
	"github.com/ameshkov/dnsstamps"
)

type Capabilities struct {
	WithQUIC bool
	DNSCrypt bool
}

// DNSRequirements maps already selected DNS detours to the exact packet scope
// protected by the feature. It does not validate ordinary DNS configuration,
// choose a Core, or mutate TLS/bootstrap settings.
func DNSRequirements(config []byte, selected map[string]bool, capabilities Capabilities) (map[string][]DNSPathRequirement, error) {
	servers, _ := dnssections.DNSTransportSections(config)
	var requirements map[string][]DNSPathRequirement
	type packetRequirement struct {
		outbound string
		need     DNSPathRequirement
	}
	seen := make(map[packetRequirement]struct{})
	for i, server := range servers {
		ref := dnsString(server, "detour")
		if !selected[ref] {
			continue
		}
		fail := func(field, code, message string) error {
			return rejectDNSDetour(fmt.Sprintf("dns.servers[%d].%s", i, field), code, message)
		}
		var need DNSPathRequirement
		kind := dnsString(server, "type")
		ip, _ := netip.ParseAddr(dnsString(server, "server"))
		switch kind {
		case "tcp", "udp":
			need.Port = 53
			need.PlainUDP = kind == "udp"
		case "https", "h3":
			need.Port = 443
		case "tls", "quic":
			need.Port = 853
		case "sdns":
			if !capabilities.DNSCrypt {
				continue
			}
			endpoint, ok := dnsCryptStampEndpoint(dnsString(server, "stamp"))
			if !ok {
				return nil, fail("stamp", "dns_zapret_dnscrypt_stamp_invalid", "Select a direct DNSCrypt stamp with a resolver IP address and UDP port for the protected Direct.")
			}
			ip = endpoint.Addr()
			need.Port = endpoint.Port()
			need.DatagramOnly = true
		default:
			return nil, fail("detour", "dns_zapret_transport_unsupported", "Select a compatible dialed DNS transport for the enabled Zapret Direct. This transport has no qualified direct packet scope.")
		}
		need.QUIC = kind == "quic" || kind == "h3"
		if need.QUIC && !capabilities.WithQUIC {
			return nil, fail("detour", "dns_zapret_quic_unavailable", "This Core build does not support DoQ or DoH3.")
		}
		if raw, ok := server["server_port"]; ok && kind != "sdns" {
			var override uint16
			if json.Unmarshal(raw, &override) != nil {
				return nil, fail("server_port", "dns_zapret_port_invalid", "Select a valid port for the protected DNS server.")
			}
			if override != 0 {
				need.Port = override
			}
		}
		if ip.IsValid() {
			need.Family = DNSFamilyIPv4
			if ip.Unmap().Is6() {
				need.Family = DNSFamilyIPv6
			}
		} else {
			resolver, strategy, ok := dnsResolver(server)
			if !ok || resolver == "" {
				return nil, fail("domain_resolver", "dns_zapret_bootstrap_required", "Select an explicit nonrecursive bootstrap resolver for the DNS endpoint hostname.")
			}
			switch strategy {
			case "ipv4_only":
				need.Family = DNSFamilyIPv4
			case "ipv6_only":
				need.Family = DNSFamilyIPv6
			}
		}
		key := packetRequirement{ref, need}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		if requirements == nil {
			requirements = make(map[string][]DNSPathRequirement)
		}
		requirements[ref] = append(requirements[ref], need)
	}
	return requirements, nil
}

func dnsCryptStampEndpoint(value string) (netip.AddrPort, bool) {
	stamp, err := dnsstamps.NewServerStampFromString(value)
	if err != nil || stamp.Proto != dnsstamps.StampProtoTypeDNSCrypt || len(stamp.ServerPk) != ed25519.PublicKeySize || stamp.ProviderName == "" {
		return netip.AddrPort{}, false
	}
	endpoint, err := netip.ParseAddrPort(stamp.ServerAddrStr)
	return endpoint, err == nil && endpoint.Port() != 0
}

func dnsString(object map[string]json.RawMessage, key string) string {
	var value string
	_ = json.Unmarshal(object[key], &value)
	return value
}

func dnsResolver(object map[string]json.RawMessage) (name, strategy string, ok bool) {
	if json.Unmarshal(object["domain_resolver"], &name) == nil && name != "" {
		return name, "", true
	}
	var options struct {
		Server   string `json:"server"`
		Strategy string `json:"strategy"`
	}
	if json.Unmarshal(object["domain_resolver"], &options) != nil || options.Server == "" {
		return "", "", false
	}
	return options.Server, options.Strategy, true
}

func rejectDNSDetour(path, code, message string) error {
	return &diagnostics.Rejection{Finding: diagnostics.Finding{
		Kind: "dns", Path: path, Code: code, Severity: diagnostics.Error,
		Message: message, MigrationOutcome: diagnostics.ManualRequired, OperatorActionRequired: true,
	}}
}
