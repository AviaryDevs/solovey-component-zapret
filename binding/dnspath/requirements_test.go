package dnspath

import (
	"crypto/ed25519"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/ameshkov/dnsstamps"
)

func TestDNSRequirementsRespectExplicitTransport(t *testing.T) {
	for _, tt := range []struct{ name, server, code string }{
		{"unsupported", `{"type":"local","detour":"a"}`, "dns_zapret_transport_unsupported"},
		{"no QUIC build capability", `{"type":"h3","detour":"a"}`, "dns_zapret_quic_unavailable"},
		{"no bootstrap", `{"type":"https","server":"dns.example","detour":"a"}`, "dns_zapret_bootstrap_required"},
		{"invalid port", `{"type":"tls","server":"2001:db8::1","server_port":70000,"detour":"a"}`, "dns_zapret_port_invalid"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := DNSRequirements(fmt.Appendf(nil, `{"dns":{"servers":[%s]}}`, tt.server), map[string]bool{"a": true}, Capabilities{})
			if err == nil || !strings.Contains(err.Error(), tt.code) {
				t.Fatalf("want %q, got %v", tt.code, err)
			}
		})
	}
	config := []byte(`{"dns":{"servers":[
		{"type":"https","server":"dns.example","domain_resolver":"bootstrap","detour":"a"},
		{"type":"tls","server":"192.0.2.1","server_port":18853,"detour":"b"},
		{"type":"quic","server":"dns.example","domain_resolver":{"server":"bootstrap","strategy":"ipv4_only"},"detour":"a"},
		{"type":"h3","server":"2001:db8::1","detour":"b"},
		{"type":"tcp","server":"192.0.2.1","detour":"a"},
		{"type":"udp","server":"2001:db8::1","server_port":1053,"detour":"b"},
		{"type":"https","server":"192.0.2.2"},{"type":"https","server":"192.0.2.3","detour":"proxy"}
	]}}`)
	got, err := DNSRequirements(config, map[string]bool{"a": true, "b": true}, Capabilities{WithQUIC: true})
	want := map[string][]DNSPathRequirement{
		"a": {{Port: 443}, {Port: 853, Family: DNSFamilyIPv4, QUIC: true}, {Port: 53, Family: DNSFamilyIPv4}},
		"b": {{Port: 18853, Family: DNSFamilyIPv4}, {Port: 443, Family: DNSFamilyIPv6, QUIC: true}, {Port: 1053, Family: DNSFamilyIPv6, PlainUDP: true}},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected protected DNS path requirements: %v, %v", got, err)
	}
}

func TestDNSRequirementsDoesNotChangeTLSVerification(t *testing.T) {
	for _, kind := range []string{"tls", "https", "quic", "h3"} {
		t.Run(kind, func(t *testing.T) {
			selected := map[string]bool{"a": true}
			authenticated := fmt.Appendf(nil, `{"dns":{"servers":[{"type":%q,"server":"192.0.2.3","detour":"a"}]}}`, kind)
			operatorChoice := fmt.Appendf(nil, `{"dns":{"servers":[{"type":%q,"server":"192.0.2.3","detour":"a","tls":{"insecure":true}}]}}`, kind)
			original := string(operatorChoice)
			capabilities := Capabilities{WithQUIC: true}
			want, err := DNSRequirements(authenticated, selected, capabilities)
			if err != nil || len(want["a"]) != 1 {
				t.Fatalf("missing packet admission requirement: %v, %v", want, err)
			}
			got, err := DNSRequirements(operatorChoice, selected, capabilities)
			if err != nil || !reflect.DeepEqual(got, want) || string(operatorChoice) != original {
				t.Fatalf("TLS option changed the packet scope or candidate: %v, %v", got, err)
			}
		})
	}
}

func TestDNSRequirementsIgnoreUnavailableDNSCrypt(t *testing.T) {
	const inactive = `{"type":"sdns","tag":"history","stamp":"sdns://preserved","detour":"direct"}`
	const plain = `{"type":"tcp","tag":"active","server":"192.0.2.1"}`
	config := []byte(`{"dns":{"final":"active","servers":` + plain + "," + inactive + `]}}`)
	if got, err := DNSRequirements(config, map[string]bool{"direct": true}, Capabilities{}); err != nil || len(got) != 0 {
		t.Fatalf("inactive DNSCrypt demanded a socket: %v, %v", got, err)
	}
}

func TestDNSRequirementsUsesSelectedDNSCryptStampEndpoint(t *testing.T) {
	for _, tt := range []struct {
		address string
		port    uint16
		family  DNSFamily
	}{
		{"192.0.2.1", 443, DNSFamilyIPv4},
		{"[2001:db8::1]", 443, DNSFamilyIPv6},
		{"[2001:db8::1]:8443", 8443, DNSFamilyIPv6},
		{"[::ffff:192.0.2.1]:9443", 9443, DNSFamilyIPv4},
	} {
		t.Run(tt.address, func(t *testing.T) {
			stamp := testDNSCryptStamp(tt.address)
			config := fmt.Appendf(nil, `{"dns":{"servers":[
				{"type":"sdns","tag":"protected","stamp":%q,"server":"192.0.2.5","server_port":53,"detour":"direct"},
				{"type":"sdns","tag":"implicit","stamp":%q},
				{"type":"fallback","servers":["protected","implicit"]}
			]}}`, stamp, stamp)
			got, err := DNSRequirements(config, map[string]bool{"direct": true}, Capabilities{DNSCrypt: true})
			want := map[string][]DNSPathRequirement{
				"direct": {{Port: tt.port, Family: tt.family, DatagramOnly: true}},
			}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("DNSCrypt must use the stamp's explicit UDP scope: %v, %v", got, err)
			}
		})
	}
}

func TestDNSRequirementsRejectUnusableDNSCryptStamp(t *testing.T) {
	for _, stamp := range []string{
		"sdns://", testDNSCryptStamp("192.0.2.1:0"), testDNSCryptStamp("not-a-literal.example:8443"),
	} {
		config := fmt.Appendf(nil, `{"dns":{"servers":[{"type":"sdns","stamp":%q,"detour":"direct"}]}}`, stamp)
		if _, err := DNSRequirements(config, map[string]bool{"direct": true}, Capabilities{DNSCrypt: true}); err == nil ||
			!strings.Contains(err.Error(), "dns_zapret_dnscrypt_stamp_invalid") || strings.Contains(err.Error(), stamp) {
			t.Fatalf("expected safe stamp diagnostic, got %v", err)
		}
	}
}

func TestDNSRequirementDeduplicationKeepsLargeCatalogOrder(t *testing.T) {
	var servers []string
	var want []DNSPathRequirement
	for port := uint16(1064); port >= 1000; port-- {
		servers = append(servers,
			fmt.Sprintf(`{"type":"tcp","server":"192.0.2.1","server_port":%d,"detour":"a"}`, port),
			fmt.Sprintf(`{"type":"tls","server":"192.0.2.2","server_port":%d,"detour":"a"}`, port))
		want = append(want, DNSPathRequirement{Port: port, Family: DNSFamilyIPv4})
	}
	servers = append(servers,
		`{"type":"tcp","server":"192.0.2.1","server_port":1000,"detour":"b"}`,
		`{"type":"udp","server":"192.0.2.1","server_port":1000,"detour":"a"}`)
	config := fmt.Appendf(nil, `{"dns":{"servers":[%s]}}`, strings.Join(servers, ","))
	got, err := DNSRequirements(config, map[string]bool{"a": true, "b": true}, Capabilities{})
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, DNSPathRequirement{Port: 1000, Family: DNSFamilyIPv4, PlainUDP: true})
	if !reflect.DeepEqual(got, map[string][]DNSPathRequirement{
		"a": want,
		"b": {{Port: 1000, Family: DNSFamilyIPv4}},
	}) {
		t.Fatalf("lost packet scope or first-occurrence order: %v", got)
	}
}

func testDNSCryptStamp(address string) string {
	stamp := dnsstamps.ServerStamp{
		Proto: dnsstamps.StampProtoTypeDNSCrypt, ServerAddrStr: address,
		ServerPk: make([]byte, ed25519.PublicKeySize), ProviderName: "2.dnscrypt-cert.example",
	}
	return stamp.String()
}
