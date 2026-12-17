// Package dnspath owns the protected DNS packet scope required by Zapret.
// Broker wire messages and privileged activation contracts remain with Panel.
package dnspath

// DNSFamily identifies the address family selected for a protected DNS path.
type DNSFamily uint8

const (
	DNSFamilyFromProfile DNSFamily = 0
	DNSFamilyIPv4        DNSFamily = 4
	DNSFamilyIPv6        DNSFamily = 6
)

// DNSPathRequirement is the feature-owned projection consumed by the Panel
// broker adapter when it builds the existing privileged request envelope.
type DNSPathRequirement struct {
	Port         uint16    `json:"port"`
	Family       DNSFamily `json:"family,omitempty"`
	QUIC         bool      `json:"quic,omitempty"`
	PlainUDP     bool      `json:"plainUDP,omitempty"`     // UDP with same-detour TCP retry on truncation.
	DatagramOnly bool      `json:"datagramOnly,omitempty"` // UDP without QUIC or a TCP retry.
}
