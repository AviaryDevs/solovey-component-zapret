package strategy

import (
	"slices"
	"strings"
	"testing"
)

const nativeTCPWindowFixture = `--template=opening-window
--payload=empty
--out-range=-n3
--lua-desync=wssize:wsize=257:scale=0
--new
--template=request-case
--payload=http_req
--out-range=-d4
--lua-desync=http_hostcase
--new=service
--filter-tcp=443
--import=opening-window
--import=request-case
--payload=all
--out-range=a
--lua-desync=wssize:wsize=1024:dir=out:forced_cutoff=http_req,tls_client_hello
`

func TestNativeTCPWindowKeepsOrderedSnapshots(t *testing.T) {
	catalog := Catalog{}
	raw := nativeTCPWindowFixture
	record, err := catalog.SealDraft(Draft{ID: "window", Name: "TCP window", Raw: &raw})
	if err != nil {
		t.Fatal(err)
	}
	if record.Raw != raw || record.VisualEditable() || len(record.Definition.ManagedLua) != 0 || record.Definition.NeedsReturn {
		t.Fatal("expected an outgoing native definition with unchanged raw text and only pinned libraries")
	}
	argv, err := record.Definition.Compile("/engine", 401, 0x120000, 0x40000000)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"--payload=empty", "--out-range=-n3", "--lua-desync=wssize:wsize=257:scale=0",
		"--payload=http_req", "--out-range=-d4", "--lua-desync=http_hostcase", "--payload=all", "--out-range=a",
		"--lua-desync=wssize:wsize=1024:dir=out:forced_cutoff=http_req,tls_client_hello"}
	if len(argv) < len(want) || !slices.Equal(argv[len(argv)-len(want):], want) || strings.Contains(strings.Join(argv, " "), "--filter-l7=") {
		t.Fatalf("window timing or action snapshots changed: %v", argv)
	}
	formatted, err := FormatNative(record.Definition)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip, err := ParseNative(record.Definition.ID, formatted)
	if err != nil || roundTrip.Revision != record.Definition.Revision {
		t.Fatalf("format changed the sealed definition: %v\n%s", err, formatted)
	}
	if _, err := record.Export().Import(); err != nil {
		t.Fatalf("round trip through transfer: %v", err)
	}
	catalog.Schema, catalog.Records = CatalogSchema, map[string]Record{}
	imported, preview, err := catalog.PreparePreset("window", PresetInput{Format: "native", Name: "TCP window", Content: []byte(raw)})
	if err != nil || len(preview.Issues) != 0 || imported.Records["window"].Definition.Revision != record.Definition.Revision {
		t.Fatalf("native preset import changed the window plan: %v, %+v", err, preview.Issues)
	}
}

func TestNativeTCPWindowValidationAndManagedNames(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"--filter-tcp=443 --lua-desync=wssize:dir=in", "requires incoming packets"},
		{"--filter-tcp=443 --lua-desync=wssize:wsize=65536", "16-bit TCP field"},
		{"--filter-tcp=443 --lua-desync=wssize:wsize=1:wsize=2", "repeated"},
		{"--filter-udp=443 --lua-desync=wssize:wsize=1", "needs a TCP port filter"},
	} {
		if _, err := ParseNative("window", tc.raw); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: expected %q, got %v", tc.raw, tc.want, err)
		}
	}
	lua := LuaDraft{Origin: "administrator", Source: "function wssize() return VERDICT_PASS end"}
	catalog := Catalog{LuaDrafts: map[string]LuaDraft{"operator": lua}}
	raw := "--filter-tcp=443 --lua-desync=wssize:wsize=257"
	record, err := catalog.SealDraft(Draft{ID: "window", Name: "Existing managed callback", Raw: &raw,
		ManagedLua: []LuaReference{{ID: "operator", Revision: lua.Revision()}}})
	if err != nil || len(record.Definition.ManagedLua) != 1 || len(record.Definition.Profiles[0].TCPWindowActions) != 0 {
		t.Fatalf("a previously saved managed name must retain its callback: %v", err)
	}
}
