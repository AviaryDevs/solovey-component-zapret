package tunprofile

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestZapretTUNProjection(t *testing.T) {
	const managed = `{"type":"tun","tag":"ingress","interface_name":"svzap-tun0","address":["192.0.2.1/30"],"mtu":1500,"stack":"gvisor","dns_mode":"disabled"}`
	const normal = `{"type":"tun","tag":"another","interface_name":"normal-tun"}`
	managed6 := strings.Replace(managed, "192.0.2.1/30", "fd71:1::1/64", 1)
	choose := func(address, stack string, linux, withGVisor bool, options ...string) error {
		inbounds := make([]json.RawMessage, 0, len(options))
		for _, value := range options {
			inbounds = append(inbounds, json.RawMessage(value))
		}
		request, err := projectInstalled(inbounds, linux, withGVisor)
		if request != nil && (request.Tag != "ingress" || request.Address.String() != address || request.Stack != stack || request.MTU != 1500) {
			t.Fatalf("unexpected admission request: %+v", request)
		}
		return err
	}
	if err := choose("", "", false, true, managed); !errors.Is(err, invalidCandidate) {
		t.Fatalf("non-Linux TUN accepted: %v", err)
	}
	for _, rows := range [][]string{
		{normal}, {managed, normal},
		{strings.Replace(managed, `"192.0.2.1/30"`, `"192.0.2.1/30","fd71:1::1/64"`, 1)},
		{strings.Replace(managed, "192.0.2.1/30", "::ffff:192.0.2.1/120", 1)},
		{strings.Replace(managed, "192.0.2.1/30", "fe80::1/64", 1)},
		{strings.Replace(managed, `"stack":`, `"auto_route":true,"stack":`, 1)},
		{strings.Replace(managed, `"stack":`, `"file_descriptor":4,"stack":`, 1)},
		{strings.NewReplacer("gvisor", "system", "192.0.2.1/30", "192.0.2.2/30").Replace(managed)},
		{strings.NewReplacer("gvisor", "mixed", "fd71:1::1/64", "fd71:1::1/128").Replace(managed6)},
	} {
		var rejected Rejection
		if err := choose("", "", true, true, rows...); !errors.As(err, &rejected) {
			t.Fatalf("unsafe TUN candidate was not rejected: %+v, err=%v", rows, err)
		}
	}
	for _, candidate := range []struct{ address, stack, options string }{
		{"192.0.2.1/30", "gvisor", managed}, {"fd71:1::1/64", "gvisor", managed6},
		{"192.0.2.1/30", "system", strings.Replace(managed, "gvisor", "system", 1)},
		{"fd71:1::1/64", "mixed", strings.Replace(managed6, "gvisor", "mixed", 1)},
	} {
		if err := choose(candidate.address, candidate.stack, true, true, candidate.options); err != nil {
			t.Fatal(err)
		}
		err := choose(candidate.address, candidate.stack, true, false, candidate.options)
		if (candidate.stack == "system" && err != nil) || (candidate.stack != "system" && !errors.Is(err, missingGVisor)) {
			t.Fatalf("wrong decision without the Core's gVisor capability: %v", err)
		}
	}
}
