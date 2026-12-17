// Package tunprofile owns the optional installed Zapret TUN candidate rules.
package tunprofile

import (
	"encoding/json"
	"net/netip"
	"runtime"

	"github.com/AviaryDevs/solovey-platform/network/routeevidence"
)

// Rejection is a bounded admission reason, distinct from a JSON decode error.
type Rejection string

func (r Rejection) Error() string { return string(r) }

const (
	invalidCandidate = Rejection("use one Linux TUN inbound with an explicit stack and IP prefix, disabled DNS, and no automatic routes or redirects")
	missingGVisor    = Rejection("the selected Core build lacks gVisor TUN support")
	invalidTCP       = Rejection("kernel TCP needs a usable next address in the TUN prefix and an MTU from 1280 to 1500")
)

// ProjectInstalled decodes a selected, installed Zapret candidate. The
// consumer supplies the selected Core's build capability. The result is
// desired state only; a broker still has to authorize the device and route.
func ProjectInstalled(inbounds []json.RawMessage, withGVisor bool) (*Request, error) {
	return projectInstalled(inbounds, runtime.GOOS == "linux", withGVisor)
}

func projectInstalled(inbounds []json.RawMessage, linux, withGVisor bool) (*Request, error) {
	var result *Request
	for _, raw := range inbounds {
		var kind struct {
			Type      string
			Interface string `json:"interface_name"`
		}
		if err := json.Unmarshal(raw, &kind); err != nil {
			return nil, err
		}
		if kind.Type != "tun" {
			continue
		}
		if result != nil || !linux {
			return nil, invalidCandidate
		}
		var input struct {
			Tag          string         `json:"tag"`
			Interface    string         `json:"interface_name"`
			Address      []netip.Prefix `json:"address"`
			MTU          uint32         `json:"mtu"`
			Stack        string         `json:"stack"`
			DNS          string         `json:"dns_mode"`
			AutoRoute    bool           `json:"auto_route"`
			AutoRedirect bool           `json:"auto_redirect"`
		}
		if json.Unmarshal(raw, &input) != nil || input.Interface != routeevidence.ZapretTUNName || len(input.Address) != 1 ||
			input.Stack == "" || input.DNS != "disabled" || input.AutoRoute || input.AutoRedirect {
			return nil, invalidCandidate
		}
		if (input.Stack == "gvisor" || input.Stack == "mixed") && !withGVisor {
			return nil, missingGVisor
		}
		var keys map[string]json.RawMessage
		if err := json.Unmarshal(raw, &keys); err != nil {
			return nil, err
		}
		for key := range keys {
			switch key {
			case "type", "tag", "interface_name", "address", "mtu", "stack", "dns_mode", "auto_route", "auto_redirect":
			default:
				return nil, invalidCandidate
			}
		}
		request := Request{Tag: input.Tag, Address: input.Address[0], MTU: input.MTU, Stack: input.Stack}
		if !request.Valid() {
			if request.LocalTCPAddress().IsValid() {
				return nil, invalidTCP
			}
			return nil, invalidCandidate
		}
		result = &request
	}
	return result, nil
}
